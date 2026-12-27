//! Paging at the HTTP boundary: opaque page tokens, and filtered pages.
//!
//! The backend pages over its own sorted index ([`PageRequest`], [`Page`]). A
//! `pageToken` is the backend's cursor, base64url-encoded so clients treat it as
//! opaque.
//!
//! # Why filtering needs a loop
//!
//! Listings are filtered by policy, so a backend page of 100 rows yields anywhere
//! from 0 to 100 visible ones. Filtering after slicing returns empty pages, which
//! many clients read as the end of the list. So [`collect_page`] pulls from the
//! backend until the page is full or the source is exhausted, and returns the
//! cursor of the last row *kept*.
//!
//! # Two ceilings
//!
//! - [`MAX_SCAN`] caps the rows one request may examine: the cost is one policy
//!   evaluation per row **scanned**, not per row returned.
//! - [`MAX_FETCHES`] caps the round trips. A `rest` mount forwards whatever the
//!   remote answered, including empty pages with an ever-advancing cursor, and a
//!   row budget cannot bound a loop that consumes no rows.
//!
//! Reaching either returns a short page *with* a cursor, so no result is lost.
//!
//! An empty page resumes from [`Page::next`]. If that does not move the cursor
//! either, the source cannot make progress and the listing is an error.
//!
//! # A client that does not page gets everything
//!
//! A request with no `pageToken` does not page, and the spec has the server
//! answer it in one response. [`collect_listing`] walks to the end for it, under
//! higher ceilings, and past those it refuses the request instead of cutting the
//! answer. An *empty* `pageToken` is how a client asks for its first page.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

use crate::catalog::{DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Page, PageRequest};
use crate::error::{AppError, Result};

/// Most rows one request may examine before yielding a short page.
///
/// Ten full pages' worth. A caller whose policy hides almost everything still
/// makes progress — each request advances the cursor by up to this many rows —
/// without any single request scanning an entire catalog.
pub const MAX_SCAN: usize = MAX_PAGE_SIZE * 10;

/// Most backend round trips one request may make before yielding a short page.
///
/// [`MAX_SCAN`] counts rows, so it cannot bound a source that returns none —
/// see the module docs. This counts fetches, which every source pays for
/// whatever it answers with. Twenty is far more than the ordinary path needs:
/// an unfiltered listing fills its page on the first fetch, and even a policy
/// hiding nineteen rows in twenty finishes inside it.
pub const MAX_FETCHES: usize = 20;

/// Most rows, and most round trips, a request that does not page may cost.
///
/// Reached, the request is refused with the way to page: a partial answer with
/// no sign of it is the one thing this must not give.
const MAX_UNPAGED_SCAN: usize = 100_000;
const MAX_UNPAGED_FETCHES: usize = 1_000;

/// Pagination query parameters, as the Iceberg REST spec spells them.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct PaginationQuery {
    /// Opaque token from a previous response's `next-page-token`.
    #[serde(rename = "pageToken")]
    pub page_token: Option<String>,

    /// Maximum items to return. Clamped to [`MAX_PAGE_SIZE`].
    #[serde(rename = "pageSize")]
    pub page_size: Option<usize>,
}

impl PaginationQuery {
    /// Builds a query from the two raw parameters.
    ///
    /// Each list endpoint declares `pageToken` and `pageSize` on its own query
    /// struct rather than `#[serde(flatten)]`-ing this one in. Flattening forces
    /// serde into `deserialize_any`, and a URL query yields every value as a
    /// string, so `pageSize=2` fails to parse as a number and the request becomes
    /// a `400`. Two explicit fields per endpoint is the cheaper trade.
    pub fn new(page_token: Option<String>, page_size: Option<usize>) -> Self {
        Self {
            page_token,
            page_size,
        }
    }

    /// The effective page size, clamped to the permitted range.
    pub fn effective_page_size(&self) -> usize {
        self.page_size
            .map(|size| size.clamp(1, MAX_PAGE_SIZE))
            .unwrap_or(DEFAULT_PAGE_SIZE)
    }

    /// How much of the listing the request asks for: a page if it carries a
    /// `pageToken`, everything if it does not.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::BadRequest`] if a token was supplied but cannot be
    /// decoded. Silently restarting from page one would make a client with a
    /// corrupted token loop over the first page forever instead of failing.
    pub fn extent(&self) -> Result<Extent> {
        if self.page_token.is_none() {
            return Ok(Extent::All);
        }
        Ok(Extent::Page(PageRequest {
            after: self.decode_cursor()?,
            limit: self.effective_page_size(),
        }))
    }

    /// Decodes the page token into a backend cursor.
    fn decode_cursor(&self) -> Result<Option<String>> {
        let Some(token) = self.page_token.as_ref().filter(|t| !t.is_empty()) else {
            return Ok(None);
        };

        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| AppError::BadRequest("Invalid page token".to_string()))?;

        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| AppError::BadRequest("Invalid page token".to_string()))
    }
}

/// Encodes a backend cursor as an opaque page token.
///
/// Base64url carries the unit separator that namespace keys contain, and signals
/// to clients that the value is not meant to be parsed or constructed.
pub fn encode_token(cursor: &str) -> String {
    URL_SAFE_NO_PAD.encode(cursor.as_bytes())
}

/// How much of a listing is asked for.
#[derive(Debug, Clone)]
pub enum Extent {
    /// Every entry, or an error: never a part of the listing without a word.
    All,
    /// One page.
    Page(PageRequest),
}

/// The part of a listing the caller may see.
#[derive(Debug)]
pub struct FilteredPage<T> {
    /// Items the caller may see.
    pub items: Vec<T>,
    /// The request for the next page, `None` once the listing has ended.
    ///
    /// Keep going until it is `None`, not until a page looks short: policy can
    /// hide a whole page whose successors still hold matches.
    pub next: Option<PageRequest>,
}

impl<T> FilteredPage<T> {
    /// [`next`](Self::next) as the `next-page-token` of an HTTP response.
    pub fn next_page_token(&self) -> Option<String> {
        let cursor = self.next.as_ref()?.after.as_deref()?;
        Some(encode_token(cursor))
    }
}

/// Collects what `extent` asks for.
///
/// # Errors
///
/// Whatever `fetch` returns, or a listing too large to answer at once.
pub async fn collect_listing<T, F, Fut, V, VFut>(
    extent: Extent,
    fetch: F,
    visible: V,
) -> Result<FilteredPage<T>>
where
    F: FnMut(PageRequest) -> Fut,
    Fut: std::future::Future<Output = Result<Page<T>>>,
    V: FnMut(T) -> VFut,
    VFut: std::future::Future<Output = (bool, T)>,
{
    let request = match extent {
        Extent::Page(request) => return collect_page(request, fetch, visible).await,
        Extent::All => PageRequest::first(MAX_PAGE_SIZE),
    };

    let bounds = Bounds {
        keep: usize::MAX,
        scan: MAX_UNPAGED_SCAN,
        fetches: MAX_UNPAGED_FETCHES,
    };
    let listing = collect(request, bounds, fetch, visible).await?;
    if listing.next.is_some() {
        return Err(AppError::BadRequest(
            "This listing is too large for one response. Request it in pages: start with an \
             empty `pageToken=`, then follow `next-page-token`."
                .to_string(),
        ));
    }
    Ok(listing)
}

/// Fills a page from `fetch`, keeping only rows `visible` accepts.
///
/// `fetch` is called repeatedly with an advancing cursor. Iteration stops when
/// the page is full, the source is exhausted, or [`MAX_SCAN`] rows have been
/// examined — see the module docs for why all three are needed.
///
/// # Errors
///
/// Propagates whatever `fetch` returns.
pub async fn collect_page<T, F, Fut, V, VFut>(
    request: PageRequest,
    fetch: F,
    visible: V,
) -> Result<FilteredPage<T>>
where
    F: FnMut(PageRequest) -> Fut,
    Fut: std::future::Future<Output = Result<Page<T>>>,
    V: FnMut(T) -> VFut,
    VFut: std::future::Future<Output = (bool, T)>,
{
    let bounds = Bounds {
        keep: request.effective_limit(),
        scan: MAX_SCAN,
        fetches: MAX_FETCHES,
    };
    collect(request, bounds, fetch, visible).await
}

/// Where [`collect`] stops: rows kept, rows examined, round trips made.
struct Bounds {
    keep: usize,
    scan: usize,
    fetches: usize,
}

async fn collect<T, F, Fut, V, VFut>(
    request: PageRequest,
    bounds: Bounds,
    mut fetch: F,
    mut visible: V,
) -> Result<FilteredPage<T>>
where
    F: FnMut(PageRequest) -> Fut,
    Fut: std::future::Future<Output = Result<Page<T>>>,
    V: FnMut(T) -> VFut,
    VFut: std::future::Future<Output = (bool, T)>,
{
    let limit = request.effective_limit();
    let resume = |after: String| PageRequest {
        after: Some(after),
        limit,
    };
    let mut cursor = request.after.clone();
    let mut kept: Vec<T> = Vec::new();
    let mut scanned = 0usize;
    let mut fetches = 0usize;

    loop {
        let batch = PageRequest {
            after: cursor.clone(),
            limit,
        };
        let page = fetch(batch).await?;
        fetches += 1;
        let exhausted = page.is_exhausted();
        let page_next = page.next.clone();

        let batch_size = page.entries.len();
        for (index, entry) in page.entries.into_iter().enumerate() {
            scanned += 1;
            let (keep, item) = visible(entry.item).await;

            // The cursor advances past every row examined, kept or not, so the
            // next request never re-examines a row that was already filtered out.
            cursor = Some(entry.cursor);

            if keep {
                kept.push(item);
                if kept.len() >= bounds.keep {
                    // Filling the page does not by itself mean more exists. If
                    // this was the last row of a batch the backend already
                    // declared exhausted, the list ends here — emitting a token
                    // would send the client after a guaranteed-empty page.
                    let more_remains = index + 1 < batch_size || !exhausted;
                    return Ok(FilteredPage {
                        items: kept,
                        next: cursor.filter(|_| more_remains).map(resume),
                    });
                }
            }
        }

        if exhausted {
            // Nothing further exists, so no token — this is the only place a
            // caller learns the list has ended.
            return Ok(FilteredPage {
                items: kept,
                next: None,
            });
        }

        if batch_size == 0 {
            // No row to advance past, so the page's own next cursor is the only
            // thing that can move this forward. See the module docs: without
            // this the next fetch is identical to the last one, forever.
            match page_next {
                Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
                // Neither the end nor a way on. Ending the listing here would
                // report a partial answer as a complete one.
                _ => {
                    return Err(AppError::Internal(
                        "A listing returned no rows and no cursor that advances, while \
                         reporting more to come"
                            .to_string(),
                    ));
                }
            }
        }

        if scanned >= bounds.scan || fetches >= bounds.fetches {
            // Short page, but a cursor: the caller must keep going. Without the
            // cursor this would look like the end of the list.
            //
            // `cursor` is `None` only when nothing has advanced it, which means
            // every fetch answered with no rows and no usable next token — and
            // that case returned above. Falling back to the incoming cursor
            // keeps the client's own position rather than restarting it.
            return Ok(FilteredPage {
                items: kept,
                next: cursor.or(request.after).map(resume),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Entry;

    fn page(items: &[&str], next: Option<&str>) -> Page<String> {
        Page {
            entries: items
                .iter()
                .map(|s| Entry {
                    cursor: s.to_string(),
                    item: s.to_string(),
                })
                .collect(),
            next: next.map(str::to_string),
        }
    }

    async fn run(
        request: PageRequest,
        batches: Vec<Page<String>>,
        allow: fn(&str) -> bool,
    ) -> FilteredPage<String> {
        let batches = std::sync::Arc::new(std::sync::Mutex::new(batches.into_iter()));
        collect_page(
            request,
            move |_req| {
                let batches = batches.clone();
                async move { Ok(batches.lock().unwrap().next().unwrap_or_else(Page::empty)) }
            },
            move |item: String| async move {
                let keep = allow(&item);
                (keep, item)
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn an_unfiltered_full_page_carries_a_token() {
        let out = run(
            PageRequest::first(2),
            vec![page(&["a", "b"], Some("b"))],
            |_| true,
        )
        .await;

        assert_eq!(out.items, vec!["a", "b"]);
        assert_eq!(out.next_page_token(), Some(encode_token("b")));
    }

    #[tokio::test]
    async fn an_exhausted_source_carries_no_token() {
        let out = run(PageRequest::first(10), vec![page(&["a"], None)], |_| true).await;
        assert_eq!(out.items, vec!["a"]);
        assert!(out.next.is_none(), "the list has ended");
    }

    /// The case the loop exists for: a whole backend page is unpermitted. Slicing
    /// first would return an empty page, which clients read as the end.
    #[tokio::test]
    async fn it_keeps_pulling_past_a_fully_hidden_batch() {
        let out = run(
            PageRequest::first(2),
            vec![
                page(&["hidden1", "hidden2"], Some("hidden2")),
                page(&["ok1", "ok2"], None),
            ],
            |s| s.starts_with("ok"),
        )
        .await;

        assert_eq!(
            out.items,
            vec!["ok1", "ok2"],
            "a fully filtered batch must not end the listing"
        );
        assert!(out.next.is_none());
    }

    /// Stopping mid-batch must resume after the last item *kept*, not after the
    /// batch — otherwise the rest of the batch is skipped silently.
    #[tokio::test]
    async fn a_page_filled_mid_batch_resumes_after_the_last_kept_item() {
        let out = run(
            PageRequest::first(2),
            vec![page(&["a", "b", "c", "d"], Some("d"))],
            |_| true,
        )
        .await;

        assert_eq!(out.items, vec!["a", "b"]);
        assert_eq!(
            out.next_page_token(),
            Some(encode_token("b")),
            "resuming at the batch end would skip c and d"
        );
    }

    /// A restrictive policy must degrade into more pages, not one unbounded scan.
    ///
    /// The source here never exhausts and never yields a visible row, which is the
    /// worst case: without a cap the request would scan forever.
    #[tokio::test]
    async fn scanning_is_bounded_and_still_reports_a_cursor() {
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = served.clone();

        let out = collect_page(
            PageRequest::first(10),
            move |request| {
                let counter = counter.clone();
                async move {
                    // An endless supply of rows the caller may not see.
                    let start = counter.fetch_add(
                        request.effective_limit(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                    let entries = (start..start + request.effective_limit())
                        .map(|i| Entry {
                            cursor: format!("hidden{i:08}"),
                            item: format!("hidden{i:08}"),
                        })
                        .collect();
                    Ok(Page {
                        entries,
                        next: Some("more".to_string()),
                    })
                }
            },
            |item: String| async move { (false, item) },
        )
        .await
        .unwrap();

        assert!(out.items.is_empty(), "nothing was visible");
        assert!(
            out.next.is_some(),
            "a capped scan must tell the caller to continue, or results are lost"
        );
        assert!(
            served.load(std::sync::atomic::Ordering::SeqCst) <= MAX_SCAN + MAX_PAGE_SIZE,
            "the scan must be bounded"
        );
    }

    /// A batch with no rows and a next cursor spins forever unless the page's
    /// own cursor is read: nothing is scanned so the cap never trips, and no
    /// entry cursor exists so the next fetch repeats the last byte for byte. A
    /// `rest` mount forwards exactly this shape whenever a remote answers an
    /// empty page with a token.
    /// A remote answering `{[], "1"}`, `{[], "2"}`, … advances its cursor every
    /// time, so the non-advancing check never fires and no row is ever scanned.
    /// Only a bound on *fetches* ends it.
    #[tokio::test]
    async fn an_endlessly_advancing_empty_source_is_bounded() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();

        let out = collect_page(
            PageRequest::first(10),
            move |_req| {
                let calls = calls.clone();
                async move {
                    let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(Page::<String> {
                        entries: Vec::new(),
                        next: Some(format!("cursor-{n}")),
                    })
                }
            },
            |item: String| async move { (true, item) },
        )
        .await
        .unwrap();

        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            MAX_FETCHES,
            "the loop must stop after MAX_FETCHES round trips"
        );
        assert!(out.items.is_empty());
        assert!(
            out.next.is_some(),
            "a bounded page is a short page with a cursor, never the end of the list"
        );
    }

    #[tokio::test]
    async fn an_empty_batch_resumes_from_the_page_cursor() {
        let out = run(
            PageRequest::first(2),
            vec![
                Page {
                    entries: Vec::new(),
                    next: Some("after-the-empty-page".to_string()),
                },
                page(&["a", "b"], None),
            ],
            |_| true,
        )
        .await;

        assert_eq!(out.items, vec!["a", "b"], "the listing continued past it");
        assert!(out.next.is_none());
    }

    /// The fetch must actually be asked for the page cursor, not the old one —
    /// otherwise the second call repeats the first and the loop only terminates
    /// because the test's batch list ran out.
    #[tokio::test]
    async fn an_empty_batch_hands_its_cursor_to_the_next_fetch() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let recorder = seen.clone();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let out = collect_page(
            PageRequest::first(2),
            move |request: PageRequest| {
                recorder.lock().unwrap().push(request.after.clone());
                let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    Ok(if n == 0 {
                        Page {
                            entries: Vec::new(),
                            next: Some("skip-to-here".to_string()),
                        }
                    } else {
                        Page::empty()
                    })
                }
            },
            |item: String| async move { (true, item) },
        )
        .await
        .unwrap();

        assert!(out.items.is_empty());
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[None, Some("skip-to-here".to_string())]
        );
    }

    /// A source that reports more to come but can neither yield a row nor move
    /// its cursor cannot make progress. That is an error, neither a hang nor a
    /// listing that looks complete.
    ///
    /// Driven by a source that *never* stops answering, and bounded by a
    /// timeout, so removing the guard fails this test rather than hanging the
    /// suite.
    #[tokio::test]
    async fn a_source_that_cannot_advance_is_an_error() {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            collect_page(
                PageRequest::first(2),
                |_request: PageRequest| async {
                    Ok(Page::<String> {
                        entries: Vec::new(),
                        // The same cursor the request already carries, forever.
                        next: Some("stuck".to_string()),
                    })
                },
                |item: String| async move { (true, item) },
            ),
        )
        .await
        .expect("must terminate rather than spin on a source that cannot advance");

        assert!(matches!(out, Err(AppError::Internal(_))), "{out:?}");
    }

    /// Without a token everything comes back, or nothing does: an unpaged
    /// listing past the ceiling is refused, never cut.
    #[tokio::test]
    async fn an_unpaged_listing_is_complete_or_refused() {
        async fn list(total: usize) -> Result<FilteredPage<usize>> {
            collect_listing(
                Extent::All,
                move |request: PageRequest| async move {
                    let start = request.after.map_or(0, |a| a.parse::<usize>().unwrap() + 1);
                    let end = (start + request.limit).min(total);
                    Ok(Page {
                        entries: (start..end)
                            .map(|i| Entry {
                                cursor: i.to_string(),
                                item: i,
                            })
                            .collect(),
                        next: (end < total).then(|| (end - 1).to_string()),
                    })
                },
                |item| async move { (true, item) },
            )
            .await
        }

        let whole = list(MAX_UNPAGED_SCAN).await.unwrap();
        assert_eq!(whole.items.len(), MAX_UNPAGED_SCAN);
        assert!(whole.next.is_none());

        let err = list(MAX_UNPAGED_SCAN + 1).await.unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert!(err.to_string().contains("pageToken="), "{err}");
    }

    #[test]
    fn page_size_is_clamped() {
        let q = PaginationQuery {
            page_token: None,
            page_size: Some(10_000),
        };
        assert_eq!(q.effective_page_size(), MAX_PAGE_SIZE);

        let q = PaginationQuery {
            page_token: None,
            page_size: Some(0),
        };
        assert_eq!(q.effective_page_size(), 1);

        assert_eq!(
            PaginationQuery::default().effective_page_size(),
            DEFAULT_PAGE_SIZE
        );
    }

    #[test]
    fn tokens_round_trip() {
        // Namespace cursors contain the unit separator, which must survive.
        let cursor = "acme\u{1F}analytics\u{1E}events";
        let q = PaginationQuery {
            page_token: Some(encode_token(cursor)),
            page_size: None,
        };
        assert_eq!(q.decode_cursor().unwrap().as_deref(), Some(cursor));
    }

    /// A supplied-but-unreadable token is a client error. Restarting silently
    /// from page one makes a client with a corrupted token loop forever.
    #[test]
    fn an_undecodable_token_is_rejected() {
        let q = PaginationQuery {
            page_token: Some("!!!not base64!!!".to_string()),
            page_size: None,
        };
        let err = q.extent().unwrap_err();
        assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn no_token_asks_for_everything_and_an_empty_one_for_the_first_page() {
        assert!(matches!(
            PaginationQuery::default().extent().unwrap(),
            Extent::All
        ));
        let first = PaginationQuery::new(Some(String::new()), Some(5));
        let Extent::Page(request) = first.extent().unwrap() else {
            panic!("a page");
        };
        assert_eq!((request.after, request.limit), (None, 5));
    }
}

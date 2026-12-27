//! What a backend can actually do, and how that is reported.
//!
//! # Why capabilities are explicit
//!
//! Backends differ. A native catalog does everything; a
//! federated mount over somebody else's REST catalog cannot commit at all,
//! because [`iceberg::Catalog`] is a *client* trait whose only commit method
//! takes a type that cannot be constructed downstream (see
//! [`store`](super::store)).
//!
//! A server that hides that difference has two options and both are bad: refuse
//! with a status that blames the caller, or accept and silently do less than was
//! asked. So every backend states what it supports, `GET /v1/config` publishes
//! the **intersection** across mounts, and an unsupported operation is refused
//! with `501` naming the mount — which is the honest answer, and one a client
//! can act on.
//!
//! # Why the intersection rather than the union
//!
//! `endpoints` in the config response is a single list describing one catalog.
//! Publishing the union would advertise an operation that fails on some
//! namespaces, which is worse than not advertising it: a client feature-detects
//! once at startup and then assumes. The intersection is the set of operations
//! that work *everywhere in this catalog*, which is the only promise a single
//! list can honestly make.
//!
//! Capabilities a mount lacks are still *reachable* on the mounts that have them
//! — the refusal is per-request, not per-server. What the intersection governs is
//! only what is advertised.

use serde::{Deserialize, Serialize};

/// What one backend supports.
///
/// Three facts, because backends differ in three ways: whether anything may
/// change, whether there are views at all, and whether this server can open the
/// storage. Everything narrower — staging, registering, purging, a transaction —
/// is a write, and is there exactly when writing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// Changing anything.
    pub write: bool,
    /// Views at all: listing, loading, creating.
    pub views: bool,
    /// Planning a scan server-side.
    ///
    /// Planning reads the snapshot's manifests through Rustberg's own `FileIO`,
    /// so it needs storage Rustberg can reach. A mount over somebody else's
    /// catalog stores nothing here, and its warehouse is not one this server
    /// holds credentials for — so it says so rather than failing on the first
    /// manifest read.
    pub scan_planning: bool,
}

impl Capabilities {
    /// Everything a native Rustberg catalog does.
    pub const fn full() -> Self {
        Self {
            write: true,
            views: true,
            scan_planning: true,
        }
    }

    /// A native catalog that may not be changed from here.
    ///
    /// Reading a view is a read and so is planning a scan, so both stay: the
    /// warehouse is one this server declared and can open.
    pub const fn read_only() -> Self {
        Self {
            write: false,
            ..Self::full()
        }
    }

    /// Somebody else's catalog, read over its REST protocol: its manifests are
    /// in storage this server does not manage, and it may serve no views.
    pub const fn remote(views: bool) -> Self {
        Self {
            write: false,
            views,
            scan_planning: false,
        }
    }

    /// The capabilities present in **both**.
    ///
    /// Used to fold many mounts into the single list `GET /v1/config` publishes.
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            write: self.write && other.write,
            views: self.views && other.views,
            scan_planning: self.scan_planning && other.scan_planning,
        }
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Read-only" and "somebody else's catalog" are different statements: the
    /// first still plans scans, because its manifests are reachable.
    #[test]
    fn a_read_only_native_mount_can_still_read_everything() {
        let native = Capabilities::read_only();
        assert!(!native.write);
        assert!(native.scan_planning && native.views);
        assert!(!Capabilities::remote(true).scan_planning);
    }

    /// The rule the config response depends on: one mount lacking a capability
    /// removes it from what the catalog as a whole advertises, in any order.
    #[test]
    fn intersection_is_limited_by_the_weakest_mount() {
        for (a, b) in [
            (Capabilities::full(), Capabilities::remote(false)),
            (Capabilities::remote(false), Capabilities::read_only()),
        ] {
            assert_eq!(a.intersect(b), Capabilities::remote(false));
        }
        let full = Capabilities::full();
        assert_eq!(full.intersect(full), full);
    }
}

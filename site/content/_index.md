+++
title = "Rustberg — a policy-first Apache Iceberg REST catalog"
description = "A policy-first Apache Iceberg REST catalog in Rust: Cedar policy on every request, enforced row filters and column masks, scoped credentials, full audit."
template = "index.html"

[extra]
# Rendered as the visible FAQ and as FAQPage structured data, from this one list.
[[extra.faq]]
q = "What is Rustberg?"
a = "An Apache Iceberg REST catalog written in Rust that authorizes every request with Cedar policy. It stores tables in an embedded redb file or in Postgres, and works with PyIceberg, Spark, Trino and DuckDB."

[[extra.faq]]
q = "How does Rustberg enforce row filters and column masks?"
a = "A restricted reader gets no storage credential. Rustberg plans the scan itself and hands back pre-signed URLs for only the files the row filter selects, and the Rustberg-Enforcement header says whether that holds against any engine or only one that applies the published read-restrictions."

[[extra.faq]]
q = "Can a column mask follow a classification instead of a column name?"
a = "Yes. Label a field classification=pii when the table is created, and a policy annotated @mask_label(\"classification=pii\") masks it — through any later rename, because labels are kept by field id."

[[extra.faq]]
q = "How does someone get temporary access to a table?"
a = "They ask for it by name with a purpose and a number of days. Whoever holds Manage on the table approves it in the console or the API, and the grant lapses on its own. A grant is something policy reads, not a rule, so a policy can still mask the PII columns. Asking does not reveal whether a table exists."

[[extra.faq]]
q = "How is Rustberg different from Apache Polaris, Lakekeeper or Unity Catalog?"
a = "It is policy-first: Cedar decides every request, restrictions are enforced through server-side planning rather than only advertised, and each response grades how strongly they hold. It can also mount those catalogs read-only behind the same policy."

[[extra.faq]]
q = "Which engines work with Rustberg?"
a = "Any Iceberg REST client. PyIceberg, Trino and DuckDB are tested against every change, as is Apache's REST Compatibility Kit. Spark and Flink connect through Iceberg's Java REST client. DuckDB reads; the others read and write."

[[extra.faq]]
q = "Which storage does Rustberg support?"
a = "Tables live on Amazon S3 and S3-compatible stores, Google Cloud Storage, Azure Data Lake Storage or a local filesystem. Reading a table under a row filter or column mask through the catalog needs S3, because only S3 URLs are pre-signed."

[[extra.faq]]
q = "Is Rustberg free and open source?"
a = "Yes, under Apache-2.0 or MIT, at your choice. It is pre-1.0: a minor release may break the API or configuration, and the changelog names every break."

[[extra.faq]]
q = "Does Rustberg need a database or other services?"
a = "No. The single binary runs with an embedded catalog file. Postgres is for running several replicas."
+++

"""Labels on the wire: set at creation, served on load, read by an unmodified client."""

import httpx
from pyiceberg.catalog.rest import RestCatalog

SCHEMA = {
    "type": "struct",
    "schema-id": 0,
    "fields": [
        {"id": 1, "name": "id", "required": True, "type": "long"},
        {"id": 2, "name": "email", "required": False, "type": "string"},
    ],
}


def test_labels_round_trip_and_pyiceberg_still_loads(
    rustberg_server: str, catalog: RestCatalog, temp_namespace: str
):
    labels = {
        "object-labels": {"domain": "sales"},
        "fields": [{"field-id": 2, "labels": {"pii": "email"}}],
    }
    created = httpx.post(
        f"{rustberg_server}/v1/namespaces/{temp_namespace}/tables",
        json={"name": "people", "schema": SCHEMA, "labels": labels},
    )
    assert created.status_code == 200, created.text
    assert created.json()["labels"] == labels

    loaded = httpx.get(f"{rustberg_server}/v1/namespaces/{temp_namespace}/tables/people")
    assert loaded.json()["labels"] == labels

    # A client that knows nothing of labels loads the table unchanged.
    table = catalog.load_table(f"{temp_namespace}.people")
    assert [f.name for f in table.schema().fields] == ["id", "email"]

    relabelled = {"object-labels": {}, "fields": [{"field-id": 1, "labels": {"key": "primary"}}]}
    put = httpx.put(
        f"{rustberg_server}/management/v1/namespaces/{temp_namespace}/tables/people/labels",
        json=relabelled,
    )
    assert put.status_code == 200, put.text
    again = httpx.get(
        f"{rustberg_server}/v1/namespaces/{temp_namespace}/tables/people",
        headers={"If-None-Match": loaded.headers["etag"]},
    )
    assert again.status_code == 200, "a label write must move the ETag"
    assert again.json()["labels"]["fields"] == relabelled["fields"]

"""Reduce Facebook page size after a payload-too-large 500."""

from unittest.mock import MagicMock

import requests
from singer_sdk.exceptions import RetriableAPIError

from tap_facebook.client import FacebookStream


def _stream() -> FacebookStream:
    stream = FacebookStream.__new__(FacebookStream)
    stream.name = "ads"
    stream.logger = MagicMock()
    stream.tolerated_http_errors = []
    return stream


def _response(status_code: int, body: bytes, url: str) -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response._content = body
    response.url = url
    response.reason = "Internal Server Error"
    return response


def test_payload_500_halves_limit_and_rewrites_retry_url():
    stream = _stream()
    prepared = requests.Request(
        "GET",
        "https://graph.facebook.com/v24.0/act_1/ads",
        params={"fields": "id", "limit": 25, "after": "cursor"},
    ).prepare()

    try:
        stream.validate_response(
            _response(
                500,
                b'{"error":{"code":1,"message":"Please reduce the amount of data you\'re asking for, then retry your request"}}',
                prepared.url,
            ),
        )
    except RetriableAPIError:
        pass
    else:
        raise AssertionError("expected RetriableAPIError")

    stream._apply_page_limit(prepared)

    assert stream._page_limit == 12
    assert "limit=12" in prepared.url
    assert "after=cursor" in prepared.url


def test_other_500_keeps_page_limit():
    stream = _stream()
    prepared = requests.Request(
        "GET",
        "https://graph.facebook.com/v24.0/act_1/ads",
        params={"limit": 25},
    ).prepare()

    try:
        stream.validate_response(
            _response(500, b'{"error":{"message":"unknown error"}}', prepared.url),
        )
    except RetriableAPIError:
        pass
    else:
        raise AssertionError("expected RetriableAPIError")

    stream._apply_page_limit(prepared)

    assert getattr(stream, "_page_limit", 25) == 25
    assert "limit=25" in prepared.url

"""Keep Agent credentials on the configured HTTPS and WSS endpoints."""
import requests


def direct_response(response):
    # raise_for_status alone accepts 3xx including resubmission via 307/308.
    if 300 <= response.status_code < 400:
        raise requests.RequestException("Redirection du Controller refusée.")
    return response


def websocket_connector():
    """Expose the same header argument on both supported websockets APIs."""
    from websockets.exceptions import InvalidHandshake

    try:
        from websockets.asyncio.client import connect
    except ImportError:  # Existing portable and distribution-provided 10.x.
        from websockets.legacy.client import Connect

        class DirectLegacy(Connect):
            def handle_redirect(self, uri):
                raise InvalidHandshake("Redirection WSS refusée.")

        return DirectLegacy

    class Direct(connect):
        def __init__(self, uri, *, extra_headers=None, **kwargs):
            super().__init__(uri, additional_headers=extra_headers, proxy=None, **kwargs)

        def process_redirect(self, exc):
            # Returning the original exception aborts the handshake immediately.
            return exc

    return Direct

"""Structured API errors for the Inbox v1 API.

Every v1 error is one JSON object with a stable machine ``code``, a human
``message`` and a ``fix`` hint that says what to change. The legacy console
routes keep their existing ``{"error": ...}`` shape; the v1 router raises
:class:`ApiError` and the HTTP handler serialises it.

The catalog below is the single place a code is defined, so the error
reference in ``docs/42-INBOX-API.md`` and the tests can enumerate it.
"""
from __future__ import annotations

from typing import Any

#: code -> (HTTP status, default message, default fix hint)
ERROR_CATALOG: dict[str, tuple[int, str, str]] = {
    "invalid_request": (400, "The request is not valid.", "Check the field named in the message."),
    "invalid_json": (400, "The request body is not valid JSON.", "Send a JSON object with Content-Type: application/json."),
    "missing_parameter": (400, "A required parameter is missing.", "Add the parameter named in the message."),
    "invalid_parameter": (400, "A parameter has an invalid value.", "Check the value against the API reference."),
    "idempotency_key_empty": (400, "The Idempotency-Key header is empty.", "Send a non-empty key or omit the header."),
    "unauthorized": (401, "Authentication is required.", "Send Authorization: Bearer <api key>."),
    "invalid_api_key": (401, "The API key is not valid.", "Check the key, or create a new one."),
    "forbidden": (403, "This key cannot access that resource.", "Use a key scoped to the inbox or organization that owns it."),
    "missing_permission": (403, "This API key lacks a required permission.", "Create a key with the permission, or use an organization key."),
    "message_rejected": (403, "The message was rejected before send.", "Check the allow and block lists and the recipient address."),
    "inbox_deactivated": (403, "The inbox is deactivated.", "Reactivate the inbox or use another inbox."),
    "limit_exceeded": (403, "A plan or resource limit was reached.", "Delete unused resources or raise the limit."),
    "not_found": (404, "The resource was not found.", "Check the identifier."),
    "method_not_allowed": (405, "The method is not allowed on this route.", "Use one of the methods listed in the API reference."),
    "conflict": (409, "The request conflicts with the current state.", "Read the resource and retry with the current values."),
    "idempotency_conflict": (409, "The idempotency key was already used for a different request.", "Use a new key for a different request."),
    "idempotency_in_progress": (409, "A request with this idempotency key is still in progress.", "Retry after the original request completes."),
    "payload_too_large": (413, "The request body is too large.", "Send a smaller body or use an attachment URL."),
    "rate_limit_exceeded": (429, "Too many requests.", "Wait for Retry-After seconds and retry."),
    "internal_error": (500, "The server could not complete the request.", "Retry; if it repeats, check the server log."),
}


class ApiError(Exception):
    """One structured v1 API error; serialised by the HTTP handler."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        status: int | None = None,
        fix: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        default_status, default_message, default_fix = ERROR_CATALOG.get(
            code, (500, "The request failed.", "")
        )
        self.code = code
        self.status = int(status if status is not None else default_status)
        self.message = message or default_message
        self.fix = default_fix if fix is None else fix
        self.extra = dict(extra or {})
        super().__init__(f"{self.code}: {self.message}")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.fix:
            payload["fix"] = self.fix
        payload.update(self.extra)
        return payload

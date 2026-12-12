"""Public Codex messages shared by the full and streaming readers.

A rollout may mirror one message in three encodings. Retain repeated prompts,
ignore private phases, and count asynchronous delivery only on a matching ACK.
"""
from __future__ import annotations

import json
from typing import Any

_PUBLIC = (None, "", "commentary", "final", "final_answer")
_ROLES = {"UserMessage": "user_message", "AgentMessage": "agent_message",
          "user": "user_message", "assistant": "agent_message"}


def content_text(parts: Any) -> str:
    if isinstance(parts, str):
        return parts
    if not isinstance(parts, list):
        return ""
    return "\n".join(
        b["text"] for b in parts
        if isinstance(b, dict) and b.get("type") in ("Text", "text", "input_text", "output_text")
        and isinstance(b.get("text"), str)
    )


def _object(value: Any) -> dict:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


class PublicMessages:
    """One instance per input stream. No recorded tool calls are executed."""

    def __init__(self) -> None:
        self.pending: dict[str, str] = {}
        self.seen_ids: set[tuple[str, str]] = set()
        self.last: tuple[str, str] | None = None
        self.channels: set[str] = set()

    def normalize(self, event: dict) -> dict:
        payload = event.get("payload")
        if not isinstance(payload, dict):
            return event
        encoding = event.get("type")
        kind = payload.get("type")
        source = payload
        call_id = payload.get("call_id")
        if encoding == "event_msg" and kind == "item_completed":
            source = payload.get("item")
            if not isinstance(source, dict):
                return {}
            role = _ROLES.get(str(source.get("type")))
            channel = "item"
        elif encoding == "event_msg" and kind in ("user_message", "agent_message"):
            role = kind
            channel = "legacy"
        elif encoding == "response_item" and kind == "message":
            role = _ROLES.get(str(source.get("role")))
            channel = "response"
        elif encoding == "response_item" and isinstance(call_id, str) and call_id:
            if kind == "function_call" and payload.get("name") == "send_message_to_user_async":
                message = _object(payload.get("arguments")).get("message")
                if isinstance(message, str) and message.strip():
                    self.pending[call_id] = message
            if kind != "function_call_output" or call_id not in self.pending:
                return event
            message = self.pending.pop(call_id)
            if _object(payload.get("output")).get("accepted") is not True:
                return event
            role, channel = "agent_message", "delivered"
            source = {"message": message, "id": call_id}
        else:
            return event

        if not role or source.get("phase") not in _PUBLIC:
            return {}
        message = content_text(source.get("message") or source.get("content"))
        if not message.strip():
            # A native refusal block can arrive without any public prose.
            return event if channel == "response" else {}
        if role == "user_message" and channel == "response" and message.lstrip().startswith(
            ("<environment_context>", "<INSTRUCTIONS>", "# AGENTS.md", "<system-reminder>", "<peer-message>")
        ):
            return {}
        item_id = source.get("id")
        if isinstance(item_id, str) and item_id:
            key = (role, item_id)
            if key in self.seen_ids:
                return {}
            self.seen_ids.add(key)
        pair = (role, message.strip())
        if pair == self.last and channel not in self.channels:
            self.channels.add(channel)
            return {}
        self.last = pair
        self.channels = {channel}
        return {**event, "type": "event_msg", "payload": {
            **source, "type": role, "message": message,
        }}

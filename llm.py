"""
llm.py - the ONE place where we talk to the language model.

Three modes, chosen with environment variables:

  MOCK_MODE=1   No API, no internet. A scripted fake model (mock_llm.py) plays the
                investigator, so the whole app works without a key.
  DEMO_CACHE=1  Real API calls, but every response is saved to cache/ and replayed
                when the exact same request is made again -> rehearse once online,
                then demo offline.
  (neither)     Normal live calls to the Anthropic API.

Settings:
  ANTHROPIC_API_KEY  your API key (live / cache-miss only)
  MODEL_NAME         which Claude model to use (never hardcoded)
  EFFORT             optional: low / medium / high (thinking effort, newer models)
"""

import hashlib
import json
import os
from pathlib import Path

CACHE_DIR = Path(__file__).resolve().parent / "cache"
MAX_TOKENS = 16000

_client = None  # created on first live call


def mock_mode() -> bool:
    return os.environ.get("MOCK_MODE") == "1"


def cache_mode() -> bool:
    return os.environ.get("DEMO_CACHE") == "1"


def mode_name() -> str:
    """Short label shown in the UI and saved in results."""
    if mock_mode():
        return "mock"
    return "live+cache" if cache_mode() else "live"


def _live_call(request: dict) -> dict:
    """Call the real Anthropic API and return a plain dict.

    We keep EVERY content block the model returns (text, tool_use, and also
    "thinking" blocks), because newer models require their thinking blocks to be
    sent back unchanged in the next request.
    """
    global _client
    import anthropic  # imported here so MOCK_MODE never needs the API at all
    if _client is None:
        # Reads ANTHROPIC_API_KEY from the environment (or an `ant auth login` profile).
        _client = anthropic.Anthropic()
    try:
        response = _client.messages.create(**request)
    except anthropic.AuthenticationError:
        raise RuntimeError("Authentication failed: set ANTHROPIC_API_KEY "
                           "(or run with MOCK_MODE=1).") from None
    except anthropic.NotFoundError:
        raise RuntimeError(f"Model '{request['model']}' not found: check MODEL_NAME.") from None
    data = response.model_dump(exclude_none=True)
    return {"content": data["content"], "stop_reason": data["stop_reason"]}


def _cache_path(request: dict) -> Path:
    """The cache file name is a fingerprint (SHA-256) of the whole request."""
    key = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    return CACHE_DIR / f"{key}.json"


def call_model(system: str, messages: list, tools: list, force_final: bool = False) -> dict:
    """Send one request to the model and return {"content": [...], "stop_reason": ...}.

    force_final=True forbids tool use, so the model must answer in text.
    """
    if mock_mode():
        import mock_llm
        return mock_llm.respond(messages, force_final)

    model = os.environ.get("MODEL_NAME")
    if not model:
        raise RuntimeError("MODEL_NAME is not set (e.g. export MODEL_NAME=<a Claude model id>). "
                           "Or run with MOCK_MODE=1.")

    request = {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "messages": messages,
        "tools": tools,
        "tool_choice": {"type": "none"} if force_final else {"type": "auto"},
    }
    # Optional: EFFORT=low|medium|high controls how hard newer models think.
    # Leave it unset for older models that don't support it.
    if os.environ.get("EFFORT"):
        request["output_config"] = {"effort": os.environ["EFFORT"]}

    if cache_mode():
        path = _cache_path(request)
        if path.exists():
            return json.loads(path.read_text())  # replay: no network needed
        result = _live_call(request)
        CACHE_DIR.mkdir(exist_ok=True)
        path.write_text(json.dumps(result, indent=2))
        return result

    return _live_call(request)

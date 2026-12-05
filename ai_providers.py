"""Thin, provider-agnostic wrapper around whichever AI backend the analyst
has configured in Settings (Anthropic, OpenAI, or a locally hosted model
via Ollama).

Deliberately minimal: one function per provider, each taking the
conversation so far (a list of {"role": "user"|"assistant", "content": str}
messages) and returning a single response string. Nothing here decides
what goes into a message or does any sanitization - that happens in
app.py before generate() is ever called, so this module has no opinion
about what's safe to send and no knowledge of AlertForge's data model.
The provider APIs are stateless, so a follow-up works by re-sending the
earlier turns along with the new message; app.py owns that history.
Keeping this small also means swapping or adding a provider later never
touches the Ask AI tab's own code - it only ever calls generate().

Uses urllib (stdlib) rather than adding a new third-party HTTP dependency,
consistent with how the existing IR Agent integration talks to its API.
"""

import json
import urllib.error
import urllib.request


class AIProviderError(Exception):
    """Raised for any failure talking to an AI provider - a bad/missing
    API key, an unreachable local endpoint, an HTTP error from the
    provider, or a response shape that didn't contain the text we
    expected. The message is written to be shown directly to the analyst,
    not logged internals."""


def _post_json(url, headers, body, timeout):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        raise AIProviderError(f"HTTP {e.code} from provider: {detail}") from e
    except urllib.error.URLError as e:
        raise AIProviderError(f"Could not reach provider: {e.reason}") from e
    except TimeoutError as e:
        raise AIProviderError("The request timed out waiting for a response.") from e
    except json.JSONDecodeError as e:
        raise AIProviderError("Provider returned a response that wasn't valid JSON.") from e


def generate_anthropic(messages, api_key, model, timeout=120):
    if not api_key:
        raise AIProviderError("No Anthropic API key configured in Settings.")
    if not model:
        raise AIProviderError("No Anthropic model configured in Settings.")
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    body = {
        "model": model,
        "max_tokens": 2048,
        "messages": messages,
    }
    result = _post_json("https://api.anthropic.com/v1/messages", headers, body, timeout)
    try:
        return "".join(
            block.get("text", "") for block in result["content"] if block.get("type") == "text"
        ).strip()
    except (KeyError, TypeError) as e:
        raise AIProviderError("Unexpected response shape from Anthropic.") from e


def generate_openai(messages, api_key, model, timeout=120):
    if not api_key:
        raise AIProviderError("No OpenAI API key configured in Settings.")
    if not model:
        raise AIProviderError("No OpenAI model configured in Settings.")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    body = {
        "model": model,
        "messages": messages,
    }
    result = _post_json("https://api.openai.com/v1/chat/completions", headers, body, timeout)
    try:
        return result["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError) as e:
        raise AIProviderError("Unexpected response shape from OpenAI.") from e


def generate_ollama(messages, model, base_url, timeout=120):
    if not base_url:
        raise AIProviderError("No local model address configured in Settings.")
    if not model:
        raise AIProviderError("No local model name configured in Settings.")
    url = base_url.rstrip("/") + "/api/chat"
    headers = {"Content-Type": "application/json"}
    body = {"model": model, "messages": messages, "stream": False}
    result = _post_json(url, headers, body, timeout)
    try:
        return result["message"]["content"].strip()
    except (KeyError, TypeError) as e:
        raise AIProviderError("Unexpected response shape from the local model.") from e


# Maps the provider id stored in app_settings.json to its generate function.
# Each function's call signature differs slightly (OpenAI/Anthropic need an
# api_key, Ollama needs a base_url instead) - generate() below adapts the
# one common call shape the Ask AI tab uses to whichever of these a given
# provider actually needs.
_PROVIDERS = {
    "anthropic": generate_anthropic,
    "openai": generate_openai,
    "ollama": generate_ollama,
}

PROVIDER_LABELS = {
    "anthropic": "Anthropic",
    "openai": "OpenAI",
    "ollama": "Local (Ollama)",
}


def generate(provider, messages, *, api_key=None, model=None, base_url=None, timeout=120):
    """Single entry point the Ask AI tab calls regardless of which
    provider is configured. `messages` is the full conversation so far
    (a plain string is accepted too and treated as one user message).
    Raises AIProviderError on any failure."""
    if provider not in _PROVIDERS:
        raise AIProviderError(f"Unknown AI provider: {provider!r}")
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    if provider == "ollama":
        return generate_ollama(messages, model, base_url, timeout=timeout)
    return _PROVIDERS[provider](messages, api_key, model, timeout=timeout)

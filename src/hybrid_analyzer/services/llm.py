"""LLM triage report through the OpenAI API."""

from __future__ import annotations

from .http import AuthError, QuotaError, ServiceError

SYSTEM_PROMPT = (
    "You are a senior SOC analyst specialised in network forensics. You receive the output "
    "of an automated analysis (offline heuristics plus threat-intelligence lookups). Write a "
    "concise triage report in Markdown with these sections: Executive summary, Risk level "
    "(Low/Medium/High/Critical with one-line justification), Key findings, Indicators of "
    "compromise worth investigating, Likely benign activity, Recommended next steps. "
    "Base every claim on the data provided; say explicitly when evidence is weak. "
    "Never invent indicators, reputation scores or threat-actor names."
)


def triage_report(api_key: str, model: str, analysis_markdown: str, language: str = "English") -> str:
    """Send the analysis summary to the model and return its Markdown report."""
    if not api_key:
        raise AuthError("OpenAI: API key missing")
    import openai  # imported lazily: optional dependency, slow to import

    client = openai.OpenAI(api_key=api_key, timeout=120)
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": f"{SYSTEM_PROMPT} Write the report in {language}."},
                {"role": "user", "content": analysis_markdown},
            ],
        )
    except openai.AuthenticationError as exc:
        raise AuthError("OpenAI: API key rejected") from exc
    except openai.RateLimitError as exc:
        raise QuotaError("OpenAI: rate limit or quota exceeded") from exc
    except openai.NotFoundError as exc:
        raise ServiceError(f"OpenAI: model '{model}' not available for this key") from exc
    except openai.OpenAIError as exc:
        raise ServiceError(f"OpenAI: {exc.__class__.__name__}") from exc
    return response.choices[0].message.content or ""

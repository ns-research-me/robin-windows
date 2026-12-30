
import base64
import streamlit as st
import model_registry
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from scrape import scrape_multiple
from search import engines_unreachable, get_search_results_detailed
from llm_utils import (
    BufferedStreamingHandler,
    default_model,
    get_model_choices,
    get_model_display_names,
    resolve_model_config,
)
from llm import get_llm, answer_followup, build_followup_context
# The investigation lives in pipeline.py, which the MCP server calls too. This
# page supplies the widgets, the spinners and the panels.
from pipeline import PipelineError, followup_model, run_investigation
from prompts import PRESETS, PRESET_PROMPTS
from store import load_investigations
from langchain_core.messages import HumanMessage, AIMessage
from config import DEPTH_LIMITS, RobinConfig, redact_secrets
from health import check_llm_health, check_search_engines, check_tor_proxy
from ui_safety import (clean_text, html_escape, md_code_span, md_escape,
                       md_link, sanitize_markdown)


def _render_pipeline_error(stage: str, err: Exception, cfg=None) -> None:
    message = str(err).strip() or err.__class__.__name__
    # A provider can quote the request, key included, in its error text.
    from config import redact_secrets
    from ui_safety import sanitize_markdown as _sanitize
    message = _sanitize(redact_secrets(message, cfg))
    lower_msg = message.lower()
    status = getattr(err, "status_code", None)
    hints = []

    if any(t in lower_msg for t in ("context length", "context_length", "too many tokens",
                                    "maximum context", "reduce the length", "token limit")):
        hints = ["- The investigation exceeded the model's context window. Lower "
                 "**Content per Page** or **Max Pages to Scrape**, or pick a model with a larger window.",
                 "- On Ollama, raise `OLLAMA_NUM_CTX` (see TROUBLESHOOTING.md)."]
    elif any(t in lower_msg for t in ("temperature", "top_p", "top_k", "reasoning_effort",
                                      "thinking_budget", "unsupported parameter", "unknown parameter",
                                      "unexpected keyword", "not supported", "deprecated parameter")):
        hints = ["- The selected model rejected a request setting. Update Robin and its "
                 "provider dependencies, or choose another model.",
                 "- Current models can require their default sampling settings; changing the API key will not fix this error."]
    elif status in (402, 429) or any(t in lower_msg for t in ("rate limit", "rate_limit", "429", "quota",
            "resource has been exhausted", "resource_exhausted", "credits are depleted", "too many requests")):
        hints = ["- The provider's rate limit or quota was reached. Check your billing and quota; "
                 "for temporary rate limits, wait and retry, or pick another model."]
    elif status in (401, 403) or any(t in lower_msg for t in ("invalid api key", "invalid_api_key",
            "authentication", "unauthorized", "permission denied", "api_key` is not set", "user not found")):
        hints = ["- Confirm the selected provider's API key is set in your `.env` or shell, "
                 "is valid, and has access to this model.",
                 "- Remove any spaces around the key and restart Robin after updating it."]
    elif "retired" in lower_msg or ((status == 404 or "model_not_found" in lower_msg)
                                    and any(t in lower_msg for t in ("deprecated", "shut down", "shutdown"))):
        hints = ["- The provider has retired this model. Select an active model from the sidebar.",
                 "- Restarting or refreshing cannot restore a retired model. Update Robin if it still appears in the picker."]
    elif any(t in lower_msg for t in ("model_not_found", "model not found", "does not exist")):
        hints = ["- Refresh the model list or restart Robin, then select a model your provider currently serves."]
    elif status == 400:
        hints = ["- The provider rejected the request. Check the error above for the setting "
                 "or input it rejected; update Robin and its provider dependencies if needed."]
    else:
        hints = ["- Check the provider error above. Retry or choose another model if the provider is unavailable."]

    st.error(
        "❌ Failed to {}.\n\nError: {}\n\n{}".format(
            stage,
            message,
            "\n".join(hints),
        )
    )
    st.stop()


def _render_no_results(headline: str, hints: list) -> None:
    """Stop the page and say plainly that nothing was found.

    An empty result is a real answer, so no report is built from whatever
    links happen to be left.
    """
    st.warning("🔍 {}\n\n{}".format(headline, "\n".join(hints)))
    st.stop()


# Cached backend calls. They live here because `st.cache_data` is Streamlit's,
# and the pipeline takes them as injected callables so a repeated query reuses
# the cached search and scrape.
@st.cache_data(ttl=200, show_spinner=False, max_entries=64)
def _cached_search(refined_query: str, threads: int):
    return get_search_results_detailed(refined_query, max_workers=threads)


def cached_search_results(refined_query: str, threads: int):
    """The cached search, except an outage: a retry has to search again."""
    outcome = _cached_search(refined_query, threads)
    if engines_unreachable(outcome["stats"]):
        _cached_search.clear(refined_query, threads)
    return outcome


@st.cache_data(ttl=200, show_spinner=False, max_entries=64)
def _cached_scrape_multiple(filtered: list, threads: int, content_chars: int):
    return scrape_multiple(filtered, max_workers=threads,
                           max_return_chars=content_chars)


def cached_scrape_multiple(filtered: list, threads: int, content_chars: int):
    """A transient scrape failure (empty dict) is not cached for 200 s, so the
    page's retry guidance actually retries (F-34)."""
    result = _cached_scrape_multiple(filtered, threads, content_chars)
    if not result:
        _cached_scrape_multiple.clear(filtered, threads, content_chars)
    return result


st.set_page_config(
    page_title="Robin: AI-Powered Dark Web OSINT Tool",
    page_icon="🕵️‍♂️",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
            .aStyle {
                font-size: 18px;
                font-weight: bold;
                padding: 5px;
                padding-left: 0px;
                text-align: left;
            }
            .colHeight { max-height: 40vh; overflow-y: auto; text-align: center; }
            .pTitle { font-weight: bold; color: #FF4B4B; margin-bottom: 0.5em; }
    </style>""",
    unsafe_allow_html=True,
)


def _ui_access_token() -> str:
    """The shared token that guards this UI, or '' when the operator left it open."""
    import os
    return (os.environ.get("ROBIN_UI_TOKEN") or "").strip()


def _token_matches(entered, expected) -> bool:
    """Constant-time comparison so a wrong token leaks no prefix timing."""
    import hmac
    expected = str(expected or "")
    if not expected:
        return False
    return hmac.compare_digest(str(entered or "").strip().encode("utf-8"),
                               expected.encode("utf-8"))


def _require_ui_token() -> bool:
    """F-02: when ROBIN_UI_TOKEN is set, nothing renders before it is entered.

    The container entrypoint generates a token when one is not supplied, so a
    network-published UI is closed by default; the Windows launcher binds to
    127.0.0.1 and runs with no token unless the operator sets one.
    """
    token = _ui_access_token()
    if not token or st.session_state.get("ui_authenticated") is True:
        return True
    st.title("Robin — access token required")
    st.caption("Enter the token printed in the container log (ROBIN_UI_TOKEN).")
    with st.form("ui_auth_form"):
        entered = st.text_input("Access token", type="password", key="ui_token_input")
        submitted = st.form_submit_button("Unlock")
    if submitted:
        if _token_matches(entered, token):
            st.session_state["ui_authenticated"] = True
            st.rerun()
        failures = int(st.session_state.get("ui_auth_failures", 0)) + 1
        st.session_state["ui_auth_failures"] = failures
        if failures >= 3:
            import time
            time.sleep(min(2.0, 0.5 * (failures - 2)))
        st.error("Invalid access token.")
    return False


def _saved_investigation_state(saved, preset_options):
    """F-11: a saved record as the session's active investigation, shape-checked.

    Files in the investigations volume can be old, hand-edited or written by
    another tool. Every field is type-checked so one malformed record cannot
    crash the page or feed a non-string to a widget/model call.
    """
    saved = saved if isinstance(saved, dict) else {}

    def text(key):
        value = saved.get(key, "")
        return value if isinstance(value, str) else ""

    def positive_int(key):
        from config import DEPTH_LIMITS
        value = saved.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        high = DEPTH_LIMITS[key][1]
        return value if 0 < value <= high else None

    saved_preset = text("preset")
    raw_key = saved.get("preset_key")
    if isinstance(raw_key, str) and raw_key in PRESETS:
        preset_key = raw_key
    elif saved_preset in preset_options:
        preset_key = preset_options[saved_preset]
    elif saved_preset in preset_options.values():
        preset_key = saved_preset
    else:
        preset_key = "threat_intel"
    raw_sources = saved.get("sources")
    sources = ([item for item in raw_sources if isinstance(item, dict)]
               if isinstance(raw_sources, list) else [])
    raw_pivots = saved.get("pivots")
    pivots = ([p for p in raw_pivots if isinstance(p, str)][:5]
              if isinstance(raw_pivots, list) else [])
    results_count = saved.get("results_count")
    if isinstance(results_count, bool) or not isinstance(results_count, int) or results_count < 0:
        results_count = len(sources)
    state = {
        "query": text("query"),
        "refined": text("refined_query"),
        "model": text("model"),
        "preset": preset_key,
        "preset_label": text("preset"),
        "sources": sources,
        "scraped": None,  # The raw scrape is not saved to disk.
        "summary": text("summary"),
        "results_count": results_count,
        "content_chars": positive_int("content_chars"),
        "max_scrape": positive_int("max_scrape"),
        "timestamp": text("timestamp"),
    }
    return state, pivots


if not _require_ui_token():
    st.stop()

st.sidebar.title("Robin")
st.sidebar.text("AI-Powered Dark Web OSINT Tool")
st.sidebar.markdown(
    """Made by [Apurv Singh Gautam](https://www.linkedin.com/in/apurvsinghgautam/)"""
)
st.sidebar.subheader("Settings")
def _env_is_set(value) -> bool:
    return bool(value and str(value).strip() and "your_" not in str(value))

# Seed session state from .env on first run. This must happen before
# get_model_choices.
_env_cfg = RobinConfig.from_env()
if "custom_api_url" not in st.session_state:
    st.session_state["custom_api_url"] = _env_cfg.custom_api_base_url or ""
if "custom_api_key" not in st.session_state:
    st.session_state["custom_api_key"] = _env_cfg.custom_api_key or ""
if "custom_api_model" not in st.session_state:
    st.session_state["custom_api_model"] = _env_cfg.custom_api_model or ""

# The config for this rerun is the environment, with whatever the user typed
# into the Custom API Provider box layered on top.
_robin_cfg = replace(
    _env_cfg,
    custom_api_base_url=st.session_state["custom_api_url"].strip() or None,
    custom_api_key=st.session_state["custom_api_key"].strip() or None,
    custom_api_model=st.session_state["custom_api_model"].strip() or None,
)

model_options = get_model_choices(_robin_cfg)
model_display_names = get_model_display_names(model_options, _robin_cfg)

# Preselect the newest inexpensive model. The rule lives in llm_utils because
# robin_investigate needs the same answer when nobody names a model.
default_model_index = (model_options.index(default_model(model_options))
                       if model_options else 0)

if not model_options:
    # Distinguish "nothing configured" from "configured but unreachable": a
    # good key with an unreachable provider is a different fix.
    try:
        _configured = model_registry.configured_providers(_robin_cfg)
    except Exception:
        _configured = []
    # In the main area, not the sidebar: with the sidebar closed, the page would
    # otherwise be blank.
    if _configured:
        st.error(
            "⛔ **Could not load models for: {}.**\n\n"
            "Check the provider's availability and model access for this key, "
            "then refresh the model list. "
            "See TROUBLESHOOTING.md.".format(", ".join(_configured))
        )
    elif Path(__file__).with_name(".env").is_dir():
        # Docker mounts a .env that does not exist yet as an empty folder.
        st.error(
            "⛔ **`.env` is a folder, not a file, so no API keys were loaded.**\n\n"
            "Docker creates an empty folder when the `.env` you mount does not "
            "exist yet. Stop Robin, delete that folder, create a `.env` file with "
            "your API key in it (see `.env.example`), and start Robin again.\n\n"
            "See TROUBLESHOOTING.md."
        )
    else:
        st.error(
            "⛔ **No LLM models available.**\n\n"
            "No API keys or local providers are configured. "
            "Set at least one in your `.env` file and restart Robin.\n\n"
            "See TROUBLESHOOTING.md."
        )
    st.stop()

model = st.sidebar.selectbox(
    "Select LLM Model",
    model_options,
    format_func=lambda m: md_escape(redact_secrets(model_display_names.get(m, m), _robin_cfg)),
    index=default_model_index,
    key="model_select",
)
if any(model_display_names.get(name, "").startswith("[ollama]") for name in model_options):
    st.sidebar.caption("Locally detected Ollama models are automatically added to this list.")

with st.sidebar.expander("🔌 Custom API Provider"):
    st.text_input(
        "Base URL",
        key="custom_api_url",
        placeholder="https://api.groq.com/openai/v1",
        max_chars=500,
        help="Base URL for any OpenAI-compatible API (Groq, Mistral, LM Studio, etc.)",
    )
    st.text_input(
        "API Key",
        key="custom_api_key",
        type="password",
        max_chars=500,
        help="API key for the custom provider (leave blank if not required)",
    )
    st.text_input(
        "Model Name",
        key="custom_api_model",
        placeholder="llama-3.3-70b-versatile",
        max_chars=200,
        help="Model to use. Required if the provider doesn't expose /v1/models for auto-discovery.",
    )
# Starting values come from ROBIN_DEFAULT_* when set, already clamped into these
# ranges by config.py; the ranges are the same ones the MCP server advertises.
threads = st.sidebar.slider(
    "Scraping Threads", *DEPTH_LIMITS["threads"], _env_cfg.default_threads,
    key="thread_slider",
)
max_results = st.sidebar.slider(
    "Max Results to Filter", *DEPTH_LIMITS["max_results"], _env_cfg.default_max_results,
    key="max_results_slider",
    help="Cap the number of raw search results passed to the LLM filter step.",
)
max_scrape = st.sidebar.slider(
    "Max Pages to Scrape", *DEPTH_LIMITS["max_scrape"], _env_cfg.default_max_scrape,
    key="max_scrape_slider",
    help="Cap the number of filtered results that get scraped for content.",
)
content_chars = st.sidebar.slider(
    "Content per Page (characters)", *DEPTH_LIMITS["content_chars"],
    _env_cfg.default_content_chars, step=1000,
    key="content_chars_slider",
    help="How much of each scraped page the model reads. Higher means richer "
         "reports and more tokens per investigation. Raising this does not slow "
         "down the Tor scrape.",
)
st.sidebar.caption(
    "~{:,} characters (~{:,} tokens) sent to the model per investigation.".format(
        content_chars * max_scrape, (content_chars * max_scrape) // 4
    )
)

st.sidebar.divider()
st.sidebar.subheader("Provider Configuration")
_providers = [
    ("OpenAI",      _robin_cfg.openai_api_key,     True),
    ("Anthropic",   _robin_cfg.anthropic_api_key,  True),
    ("Google",      _robin_cfg.google_api_key,     True),
    ("Mistral",     _robin_cfg.mistral_api_key,    True),
    ("OpenRouter",  _robin_cfg.openrouter_api_key, True),
    ("Ollama",      _robin_cfg.ollama_base_url,    False),
    ("llama.cpp",   _robin_cfg.llama_cpp_base_url, False),
]
for name, value, is_cloud in _providers:
    if _env_is_set(value):
        st.sidebar.markdown(f"&ensp;✅ **{name}** — configured")
    elif is_cloud:
        st.sidebar.markdown(f"&ensp;⚠️ **{name}** — API key not set")
    else:
        st.sidebar.markdown(f"&ensp;🔵 **{name}** — not configured *(optional)*")

with st.sidebar.expander("⚙️ Prompt Settings"):
    # Labels come from the preset catalog, so the sidebar and the MCP tools name
    # the four domains identically.
    preset_options = {label: key for key, (label, _) in PRESETS.items()}
    preset_placeholders = {
        "threat_intel": "e.g. Pay extra attention to cryptocurrency wallet addresses and exchange names.",
        "ransomware_malware": "e.g. Highlight any references to double-extortion tactics or known ransomware-as-a-service affiliates.",
        "personal_identity": "e.g. Flag any passport or government ID numbers and note which country they appear to be from.",
        "corporate_espionage": "e.g. Prioritize any mentions of source code repositories, API keys, or internal Slack/email dumps.",
    }
    _preset_keys = list(preset_options.values())
    selected_preset_label = st.selectbox(
        "Research Domain",
        list(preset_options.keys()),
        index=(_preset_keys.index(_env_cfg.default_preset)
               if _env_cfg.default_preset in _preset_keys else 0),
        key="preset_select",
    )
    selected_preset = preset_options[selected_preset_label]
    st.text_area(
        "System Prompt",
        value=PRESET_PROMPTS[selected_preset].strip(),
        height=200,
        disabled=True,
        key="system_prompt_display",
    )
    custom_instructions = st.text_area(
        "Custom Instructions (optional)",
        placeholder=preset_placeholders[selected_preset],
        height=100,
        max_chars=5000,
        key="custom_instructions",
    )

st.sidebar.divider()
st.sidebar.subheader("Health Checks")

if st.sidebar.button("🔌 Check LLM Connection", use_container_width=True):
    with st.sidebar:
        with st.spinner(f"Testing {md_escape(model)}..."):
            result = check_llm_health(model, _robin_cfg)
        if result["status"] == "up":
            st.sidebar.success(
                f"✅ **{md_escape(result['provider'])}** — Connected ({result['latency_ms']}ms)"
            )
        else:
            st.sidebar.error(
                f"❌ **{md_escape(result['provider'])}** — Failed\n\n"
                f"{sanitize_markdown(redact_secrets(result['error'], _robin_cfg))}"
            )

if st.sidebar.button("🔍 Check Search Engines", use_container_width=True):
    with st.sidebar:
        with st.spinner("Checking Tor proxy..."):
            tor_result = check_tor_proxy()
        if tor_result["status"] == "down":
            st.sidebar.error(
                f"❌ **Tor Proxy** — Not reachable\n\n{sanitize_markdown(tor_result['error'])}\n\n"
                "Ensure Tor is running: `sudo systemctl start tor`"
            )
        elif tor_result["status"] != "up":
            st.sidebar.warning(
                f"⏳ **Tor Proxy** — Still starting\n\n{sanitize_markdown(tor_result['error'])}\n\n"
                "The engines cannot be reached until Tor has bootstrapped."
            )
        else:
            st.sidebar.success(
                f"✅ **Tor Proxy** — Connected ({tor_result['latency_ms']}ms)"
            )
            with st.spinner("Pinging 16 search engines via Tor..."):
                engine_results = check_search_engines()
            up_count = sum(1 for r in engine_results if r["status"] == "up")
            total = len(engine_results)
            if up_count == total:
                st.sidebar.success(f"✅ **All {total} engines reachable**")
            elif up_count > 0:
                st.sidebar.warning(f"⚠️ **{up_count}/{total} engines reachable**")
            else:
                st.sidebar.error(f"❌ **0/{total} engines reachable**")

            for r in engine_results:
                if r["status"] == "up":
                    st.sidebar.markdown(
                        f"&ensp;🟢 **{r['name']}** — {r['latency_ms']}ms"
                    )
                else:
                    st.sidebar.markdown(
                        f"&ensp;🔴 **{md_escape(r['name'])}** — {md_escape(r['error'])}"
                    )

st.sidebar.divider()
st.sidebar.subheader("📂 Past Investigations")
saved_investigations = load_investigations()
if saved_investigations:
    inv_labels = [
        md_escape("{} — {}".format(
            str(inv.get("_filename", "")).replace("investigation_", "").replace(".json", ""),
            str(inv.get("query", ""))[:40]))
        for inv in saved_investigations
    ]
    selected_inv_label = st.sidebar.selectbox(
        "Load investigation", ["(none)"] + inv_labels, key="inv_select"
    )
    if selected_inv_label != "(none)":
        selected_inv_idx = inv_labels.index(selected_inv_label)
        if st.sidebar.button("📂 Load", use_container_width=True, key="load_inv_btn"):
            _saved = saved_investigations[selected_inv_idx]
            _state, _pivots = _saved_investigation_state(_saved, preset_options)
            st.session_state["active_investigation"] = _state
            st.session_state["chat_history"] = []
            # The saved record carries the pivots, so a reloaded investigation
            # offers the same follow-up searches as the run that wrote it.
            st.session_state["pivot_suggestions"] = _pivots
            st.rerun()
else:
    st.sidebar.caption("No saved investigations yet.")


_, logo_col, _ = st.columns(3)
with logo_col:
    st.image(".github/assets/robin_logo.png", width=200)

with st.form("search_form", clear_on_submit=True):
    col_input, col_button = st.columns([10, 1])
    query = col_input.text_input(
        "Enter Dark Web Search Query",
        placeholder="Enter Dark Web Search Query",
        label_visibility="collapsed",
        max_chars=2000,
        key="query_input",
    )
    run_button = col_button.form_submit_button("Run")

status_slot = st.empty()
_stat_cols = st.columns(3)
p1, p2, p3 = [col.empty() for col in _stat_cols]
notes_placeholder = st.empty()
sources_placeholder = st.empty()
findings_placeholder = st.empty()


def _render_investigation_body(inv, cfg=None):
    """Render Notes / Sources / Findings / Download for a stored investigation."""
    from config import RobinConfig, redact_secrets
    cfg = cfg if cfg is not None else RobinConfig.from_env()
    sources = inv.get("sources")
    sources = sources if isinstance(sources, list) else []
    with st.expander("📋 Notes", expanded=False):
        st.markdown(f"**Refined Query:** `{md_code_span(redact_secrets(inv.get('refined', ''), cfg))}`")
        st.markdown(
            f"**Model:** `{md_code_span(redact_secrets(inv.get('model', ''), cfg))}` &nbsp;&nbsp; "
            f"**Domain:** {md_escape(inv.get('preset_label') or inv.get('preset', ''))}"
        )
        _counts = f"**Sources:** {len(sources)}"
        if inv.get("scraped"):
            _counts += f" &nbsp;&nbsp; **Scraped:** {len(inv['scraped'])}"
        st.markdown(_counts)
    with st.expander(f"🔗 Sources ({len(sources)} results)", expanded=False):
        for i, item in enumerate(sources, 1):
            if not isinstance(item, dict):
                continue
            st.markdown(f"{i}. {md_link(item.get('title') or 'Untitled', item.get('link') or '')}")
    st.subheader(":red[🔎 Findings]", anchor=None, divider="gray")
    summary = inv.get("summary", "") or ""
    summary = summary if isinstance(summary, str) else str(summary)
    st.markdown(sanitize_markdown(summary))
    if summary:
        now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        b64 = base64.b64encode(summary.encode()).decode()
        href = (
            f'<div class="aStyle">📥 <a href="data:file/markdown;base64,{b64}" '
            f'download="summary_{now}.md">Download</a></div>'
        )
        st.markdown(href, unsafe_allow_html=True)


def _followup_history_messages(chat_history, max_turns=5):
    """Convert the last `max_turns` Q&A turns into LangChain messages for the model."""
    recent = chat_history[-(max_turns * 2):] if chat_history else []
    msgs = []
    for turn in recent:
        if turn.get("role") == "user":
            msgs.append(HumanMessage(content=turn.get("content", "")))
        else:
            msgs.append(AIMessage(content=turn.get("content", "")))
    return msgs


def _render_chat_panel(inv):
    """Suggested pivots, chat history, clear control, and the follow-up input."""
    st.divider()
    st.subheader(":red[💬 Follow-up Chat]", anchor=None, divider="gray")

    # One click on a suggested pivot runs it as a new investigation.
    pivots = [p for p in (st.session_state.get("pivot_suggestions") or [])
              if isinstance(p, str) and p.strip()][:5]
    if pivots:
        st.caption("Suggested pivots — click to run as a new investigation:")
        pivot_cols = st.columns(len(pivots))
        for i, (col, pq) in enumerate(zip(pivot_cols, pivots)):
            if col.button(f"🔎 {md_escape(pq, 120)}", key=f"pivot_{i}", use_container_width=True):
                st.session_state["pivot_query"] = " ".join(clean_text(pq).split())[:200]
                st.rerun()

    for turn in st.session_state.get("chat_history", []):
        if not isinstance(turn, dict):
            continue
        role = turn.get("role") if turn.get("role") in ("user", "assistant") else "assistant"
        with st.chat_message(role):
            st.markdown(sanitize_markdown(turn.get("content", "")))

    if st.session_state.get("chat_history"):
        if st.button("🧹 Clear chat", key="clear_chat"):
            st.session_state["chat_history"] = []
            st.rerun()

    # A follow-up is answered from this investigation's context.
    followup = st.chat_input("Ask a follow-up about this investigation", max_chars=2000)
    if followup:
        with st.chat_message("user"):
            st.markdown(sanitize_markdown(followup))
        # Budget the follow-up against the same amount of evidence the summary
        # saw. A fixed 12,000 would answer chat questions from a fraction of a
        # high-budget investigation while the report used all of it.
        _inv_budget = inv.get("content_chars") and inv.get("max_scrape")
        context = build_followup_context(
            inv.get("query", ""), inv.get("refined", ""),
            inv.get("sources", []), inv.get("scraped"), inv.get("summary", ""),
            char_budget=(inv["content_chars"] * inv["max_scrape"]) if _inv_budget else 12000,
        )
        history = _followup_history_messages(st.session_state.get("chat_history", []))
        with st.chat_message("assistant"):
            answer_slot = st.empty()
            acc = {"text": ""}

            def _emit(chunk: str):
                acc["text"] += chunk
                answer_slot.markdown(sanitize_markdown(acc["text"]))

            try:
                # The stored model is provenance. A report an agent saved
                # stores "host", which is not a model this page can build, so
                # the follow-up runs on the sidebar's model instead.
                f_llm = get_llm(followup_model(
                    inv.get("model"), model,
                    lambda name: resolve_model_config(name, _robin_cfg) is not None,
                ), _robin_cfg)
                f_llm.callbacks = [BufferedStreamingHandler(ui_callback=_emit)]
                answer = answer_followup(
                    f_llm, followup, context, history=history,
                    preset=inv.get("preset", "threat_intel"),
                )
                # Reasoning models stream nothing, so fall back to the return value.
                if not acc["text"].strip() and answer:
                    acc["text"] = answer
                    answer_slot.markdown(sanitize_markdown(answer))
            except Exception as e:
                acc["text"] = f"⚠️ Failed to answer follow-up: {redact_secrets(e, _robin_cfg)}"
                answer_slot.markdown(sanitize_markdown(acc["text"]))

        st.session_state.setdefault("chat_history", [])
        st.session_state["chat_history"].append({"role": "user", "content": followup})
        st.session_state["chat_history"].append({"role": "assistant", "content": acc["text"]})


_STAGE_LABELS = {
    "load_llm": "🔄 Loading LLM...",
    "refine": "🔄 Refining query...",
    "search": "🔍 Searching dark web...",
    "filter": "🗂️ Filtering results...",
    "scrape": "📜 Scraping content...",
    "summarize": "✍️ Generating summary...",
    "pivots": "💡 Suggesting pivots...",
    "save": "💾 Saving investigation...",
}


class _StageIndicator:
    """One spinner at a time in the status slot, driven by the pipeline.

    The investigation is one blocking call, so the stage callback enters and
    closes the spinner's context managers by hand instead of a `with` block.
    """

    def __init__(self, slot):
        self._slot = slot
        self._stack = None

    def show(self, label: str) -> None:
        self.close()
        if not label:
            return
        stack = ExitStack()
        stack.enter_context(self._slot.container())
        stack.enter_context(st.spinner(label))
        self._stack = stack

    def close(self) -> None:
        if self._stack is not None:
            self._stack.close()
            self._stack = None


def _render_stat(slot, title, value) -> None:
    # Raw HTML slot: every interpolated value is escaped (F-03).
    slot.container(border=True).markdown(
        f"<div class='colHeight'><p class='pTitle'>{html_escape(title)}</p>"
        f"<p>{html_escape(value)}</p></div>",
        unsafe_allow_html=True,
    )


class _StatTiles:
    """The three counters: "…" while a tile's stage runs, its value once done."""

    _ORDER = tuple(_STAGE_LABELS)
    _TILES = (
        ("Refined Query", "refine", lambda inv: inv.refined),
        ("Search Results", "search", lambda inv: len(inv.results)),
        ("Filtered Results", "filter", lambda inv: len(inv.filtered)),
    )

    def __init__(self, slots):
        self._slots = slots
        self._reached = -1

    def stage_started(self, stage: str, inv) -> None:
        if stage in self._ORDER:
            self._reached = self._ORDER.index(stage)
        self._render(inv, running=True)

    def finish(self, inv) -> None:
        self._render(inv, running=False)

    def fail(self) -> None:
        """Clear the tile whose stage failed, so no "…" is left behind."""
        for slot, (_, stage, _) in zip(self._slots, self._TILES):
            if self._ORDER.index(stage) == self._reached:
                slot.empty()

    def _render(self, inv, running: bool) -> None:
        for slot, (title, stage, value) in zip(self._slots, self._TILES):
            position = self._ORDER.index(stage)
            if position < self._reached or (position == self._reached and not running):
                _render_stat(slot, title, value(inv))
            elif position == self._reached:
                _render_stat(slot, title, "…")


# A run is triggered by a submitted query OR a one-click pivot from the chat panel.
_pivot_query = st.session_state.pop("pivot_query", None)
_active_query = _pivot_query or query
_do_run = bool(_active_query) and (run_button or _pivot_query is not None)

if _do_run:
    query = _active_query
    for k in ["active_investigation", "chat_history", "pivot_suggestions"]:
        st.session_state.pop(k, None)

    _indicator = _StageIndicator(status_slot)
    _tiles = _StatTiles((p1, p2, p3))
    _summary_view = {"slot": None, "text": ""}

    def _on_stage(stage: str, inv) -> None:
        # The findings panel opens as the summary starts.
        if stage == "summarize" and _summary_view["slot"] is None:
            with findings_placeholder.container():
                st.subheader(":red[🔎 Findings]", anchor=None, divider="gray")
                _summary_view["slot"] = st.empty()
        _tiles.stage_started(stage, inv)
        _indicator.show(_STAGE_LABELS.get(stage, ""))

    def _on_token(chunk: str) -> None:
        _summary_view["text"] += chunk
        if _summary_view["slot"] is not None:
            _summary_view["slot"].markdown(sanitize_markdown(_summary_view["text"]))

    try:
        investigation = run_investigation(
            _robin_cfg, query, model,
            preset=selected_preset,
            custom_instructions=custom_instructions,
            max_results=max_results,
            max_scrape=max_scrape,
            content_chars=content_chars,
            threads=threads,
            on_stage=_on_stage,
            on_token=_on_token,
            search_fn=cached_search_results,
            scrape_fn=cached_scrape_multiple,
            preset_label=selected_preset_label,
        )
    except PipelineError as e:
        _tiles.fail()
        _render_pipeline_error(e.action, e.original, _robin_cfg)
    finally:
        _indicator.close()

    _tiles.finish(investigation)

    if investigation.status == "engines_unreachable":
        _render_no_results(
            "No search engine answered, so nothing was searched.",
            [
                "- This is not an empty result: the search never ran.",
                "- Run **Check Search Engines** in the sidebar to see which are down.",
                "- Confirm Tor is running and reachable on `socks5h://127.0.0.1:9050`.",
            ],
        )

    if investigation.status == "no_results":
        _render_no_results(
            "No dark web results came back for this query.",
            [
                "- Try broader or differently worded search terms.",
                "- Run **Check Search Engines** in the sidebar; onion engines have irregular uptime.",
                "- Confirm Tor is running and reachable on `socks5h://127.0.0.1:9050`.",
            ],
        )

    if investigation.status == "nothing_relevant":
        _render_no_results(
            "Found {} raw links, but none of them matched this query.".format(
                len(investigation.results)
            ),
            [
                "- The engines that responded returned nothing relevant to these terms.",
                "- Try broader terms, or a different phrasing of the same question.",
                "- Robin stops here on purpose rather than summarizing unrelated pages.",
            ],
        )

    if investigation.status == "nothing_readable":
        _render_no_results(
            "Found {} relevant results, but none of the pages could be read "
            "over Tor right now.".format(len(investigation.filtered)),
            [
                "- Onion services have irregular uptime; the same pages often answer a few minutes later.",
                "- Retry this investigation in a few minutes.",
                "- Run **Check Search Engines** in the sidebar to confirm Tor is healthy.",
                "- Raise **Max Pages to Scrape** so more candidates are tried.",
            ],
        )

    with notes_placeholder.container():
        with st.expander("📋 Notes", expanded=False):
            st.markdown(f"**Refined Query:** `{md_code_span(investigation.refined)}`")
            st.markdown(f"**Model:** `{md_code_span(model)}` &nbsp;&nbsp; "
                        f"**Domain:** {md_escape(selected_preset_label)}")
            st.markdown(
                f"**Results found:** {len(investigation.results)} &nbsp;&nbsp; "
                f"**Filtered to:** {len(investigation.filtered)} &nbsp;&nbsp; "
                f"**Scraped:** {len(investigation.scraped)}"
            )

    with sources_placeholder.container():
        with st.expander(f"🔗 Sources ({len(investigation.filtered)} results)", expanded=False):
            for i, item in enumerate(investigation.filtered, 1):
                title = item.get("title", "Untitled")
                link = item.get("link", "")
                st.markdown(f"{i}. {md_link(title, link)}")

    with findings_placeholder.container():
        st.subheader(":red[🔎 Findings]", anchor=None, divider="gray")
        st.markdown(sanitize_markdown(investigation.summary))
        now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        fname = f"summary_{now}.md"
        b64 = base64.b64encode(investigation.summary.encode()).decode()
        href = f'<div class="aStyle">📥 <a href="data:file/markdown;base64,{b64}" download="{fname}">Download</a></div>'
        st.markdown(href, unsafe_allow_html=True)

    if investigation.saved_as:
        status_slot.success(
            f"✔️ Pipeline completed successfully! Investigation saved as `{md_code_span(investigation.saved_as)}`"
        )
    else:
        # The report is on the page and downloadable; only the copy on disk is
        # missing, and that is a mount permission problem with a known fix.
        status_slot.warning(
            "✔️ Pipeline completed, but the investigation could not be saved to disk.\n\n"
            'See "Saved investigations fail with permission denied on Linux" in '
            "TROUBLESHOOTING.md."
        )

    # Persist as the active investigation so it survives chat reruns.
    st.session_state["active_investigation"] = {
        "query": query,
        "refined": investigation.refined,
        "model": model,
        "preset": selected_preset,
        "preset_label": selected_preset_label,
        "sources": investigation.filtered,
        "scraped": investigation.scraped,
        "summary": investigation.summary,
        "results_count": len(investigation.results),
        "content_chars": content_chars,
        "max_scrape": max_scrape,
        # Both shapes carry the same keys. This one stays empty because the banner
        # above the chat panel only dates an investigation loaded from disk.
        "timestamp": "",
    }
    st.session_state["chat_history"] = []
    st.session_state["pivot_suggestions"] = investigation.pivots

    _render_chat_panel(st.session_state["active_investigation"])

# Returning visit (no run this pass, e.g. after a chat submit or a loaded
# investigation): render the active investigation and its chat panel.
elif st.session_state.get("active_investigation"):
    _inv = st.session_state["active_investigation"]
    _ts = _inv.get("timestamp")
    st.info(f"📂 **{md_escape(_inv.get('query', ''))}**"
            + (f" — {md_escape(str(_ts)[:16])}" if _ts else ""))
    _render_investigation_body(_inv, _robin_cfg)
    _render_chat_panel(_inv)

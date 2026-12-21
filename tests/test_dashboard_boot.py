"""Offline UI bootstrap smoke test; real Streamlit launch is still environment-specific."""
import contextlib
import runpy
import sys
import types


def test_dashboard_bootstrap_without_user_interaction(monkeypatch):
    class SessionState(dict):
        def __getattr__(self, key):
            try:
                return self[key]
            except KeyError as exc:
                raise AttributeError(key) from exc
        def __setattr__(self, key, value):
            self[key] = value

    fake = types.ModuleType("streamlit")
    fake.session_state = SessionState()
    fake.set_page_config = lambda **kwargs: None
    fake.title = lambda *args, **kwargs: None
    fake.caption = lambda *args, **kwargs: None
    fake.warning = lambda *args, **kwargs: None
    fake.write = lambda *args, **kwargs: None
    fake.text_input = lambda label, value="", **kwargs: value
    fake.file_uploader = lambda *args, **kwargs: None
    fake.button = lambda *args, **kwargs: False
    fake.tabs = lambda names: [contextlib.nullcontext() for _ in names]
    fake.columns = lambda count: [types.SimpleNamespace(metric=lambda *a, **k: None) for _ in range(count)]
    fake.spinner = lambda *args, **kwargs: contextlib.nullcontext()
    fake.expander = lambda *args, **kwargs: contextlib.nullcontext()
    for name in ("divider", "subheader", "dataframe", "info", "error", "json",
                 "code", "markdown", "download_button", "selectbox"):
        setattr(fake, name, lambda *args, **kwargs: None)
    monkeypatch.setitem(sys.modules, "streamlit", fake)
    runpy.run_path("app.py", run_name="breachmap_dashboard_smoke")

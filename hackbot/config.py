import os
import re
import yaml
from pathlib import Path
from dataclasses import dataclass, field


def _expand_env(value):
    if isinstance(value, str):
        return re.sub(
            r"\$\{(\w+)\}",
            lambda m: os.environ.get(m.group(1), ""),
            value,
        )
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


@dataclass
class DeepSeekConfig:
    api_key: str = ""
    base_url: str = "https://api.deepseek.com"
    model: str = "deepseek-flash"
    reasoning_model: str = "deepseek-reasoner"


@dataclass
class ProxyConfig:
    provider: str = "webshare"
    api_key: str = ""
    rotate: bool = True


@dataclass
class TelegramConfig:
    bot_token: str = ""
    chat_id: str = ""


@dataclass
class BurpConfig:
    api_url: str = "http://127.0.0.1:9876/mcp"
    api_key: str = ""


@dataclass
class BrowserConfig:
    executable: str = "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
    headless: bool = False
    burp_proxy: str = "127.0.0.1:8080"


@dataclass
class DefaultsConfig:
    scope_type: str = "small"
    max_duration_hours: int = 4
    max_tokens_per_agent: int = 8000
    findings_dir: str = "engagements"


@dataclass
class HackBotConfig:
    deepseek: DeepSeekConfig = field(default_factory=DeepSeekConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    burp: BurpConfig = field(default_factory=BurpConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    defaults: DefaultsConfig = field(default_factory=DefaultsConfig)

    @classmethod
    def load(cls, path: str = "config.yaml") -> "HackBotConfig":
        config_path = Path(path)
        if not config_path.exists():
            return cls()

        with open(config_path) as f:
            raw = yaml.safe_load(f) or {}

        raw = _expand_env(raw)

        cfg = cls()
        for section_name, section_cls in [
            ("deepseek", DeepSeekConfig),
            ("proxy", ProxyConfig),
            ("telegram", TelegramConfig),
            ("burp", BurpConfig),
            ("browser", BrowserConfig),
            ("defaults", DefaultsConfig),
        ]:
            if section_name in raw and isinstance(raw[section_name], dict):
                setattr(cfg, section_name, section_cls(**raw[section_name]))

        return cfg

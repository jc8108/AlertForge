"""Plugins that ship with AlertForge. Listed explicitly (not discovered) so
PyInstaller bundles them into the exe."""

from .core_actions import CoreActions
from .ir_agent import IRAgentPlugin
from .servicenow import ServiceNowSearch
from .web_search import WebSearch

BUILTIN_PLUGINS = [CoreActions, IRAgentPlugin, WebSearch, ServiceNowSearch]

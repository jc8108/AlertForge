"""Everyday right-click actions, written as a plugin like any other - which
keeps the plugin API honest: if it's good enough for these, it's good
enough for an outside integration."""

from alertforge.api import EntityType, Plugin

LOOKUP_TYPES = (EntityType.IP, EntityType.HASH, EntityType.URL, EntityType.DOMAIN)
DEFANG_TYPES = (EntityType.IP, EntityType.URL, EntityType.DOMAIN, EntityType.EMAIL)


class CoreActions(Plugin):
    id = "core_actions"
    name = "Core actions"
    description = "Copy, defang and VirusTotal lookup for any value you right-click."

    def register(self, ctx):
        self.ctx = ctx
        ctx.add_action("Copy value", self.copy)
        ctx.add_action("Copy defanged", self.copy_defanged, accepts=DEFANG_TYPES)
        ctx.add_action("Look up on VirusTotal", self.virustotal, accepts=LOOKUP_TYPES)

    def copy(self, entity):
        self.ctx.copy_to_clipboard(entity.value)

    def copy_defanged(self, entity):
        from parser_core import text_tool_defang
        self.ctx.copy_to_clipboard(text_tool_defang(entity.value))

    def virustotal(self, entity):
        from parser_core import virustotal_url
        url = virustotal_url(entity.value)
        if url:
            self.ctx.open_url(url)
        else:
            self.ctx.show_info("VirusTotal", f"{entity.value} isn't something VirusTotal can look up.")

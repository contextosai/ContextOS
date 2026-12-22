"""The agent skills are well formed, and contextos-guard matches the runtime's source."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
SKILLS = sorted(path.parent for path in ROOT.glob("skills/*/SKILL.md"))
GUARD = ROOT / "skills/contextos-guard"
# Reasons that only accompany an allowed call, so no message shows them.
ALLOWING = {"task_authorized", "sensitive_read_redacted"}


class SkillTests(unittest.TestCase):
    def test_frontmatter_follows_the_agent_skills_format(self):
        for skill in SKILLS:
            _, front, body = (skill / "SKILL.md").read_text().split("---\n", 2)
            fields = dict(line.split(": ", 1) for line in front.splitlines())
            with self.subTest(skill.name):
                self.assertEqual(fields["name"], skill.name)
                self.assertRegex(skill.name, r"^[a-z0-9]+(-[a-z0-9]+)*$")
                self.assertLessEqual(len(fields["description"]), 1024)
                self.assertLessEqual(len(fields.get("compatibility", "")), 500)
                self.assertLessEqual(set(fields), {"name", "description", "license", "compatibility"})
                self.assertLess(len(body.splitlines()), 500)

    def test_relative_links_resolve(self):
        for skill in SKILLS:
            for page in skill.rglob("*.md"):
                for link in re.findall(r"\]\((?!https?:|#)([^)#]+)", page.read_text()):
                    self.assertTrue((page.parent / link).exists(), f"{page}: {link}")

    def test_the_plugin_lists_every_skill(self):
        manifest = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
        (plugin,) = manifest["plugins"]
        listed = sorted((ROOT / plugin["source"] / path).resolve() for path in plugin["skills"])
        self.assertEqual(listed, SKILLS)

    def test_every_rule_a_message_can_name_is_explained(self):
        source = (ROOT / "crates/contextos-endpoint/src/decide.rs").read_text()
        codes = set(re.findall(r'\bd\.add\(\s*"([a-z_]+)"', source)) - ALLOWING
        self.assertGreater(len(codes), 30)
        table = (GUARD / "references/rules.md").read_text()
        explained = {code for row in table.splitlines() if row.startswith("| `")
                     for code in re.findall(r"`([a-z_]+)`", row.split("|")[1])}
        self.assertEqual(codes - explained, set())

    def test_the_installer_pins_a_published_release(self):
        script = (GUARD / "scripts/install_ctx.sh").read_text()
        (tag,) = re.findall(r'^TAG="([^"]+)"$', script, re.M)
        self.assertTrue((ROOT / f"docs/releases/{tag}.md").is_file(), tag)
        self.assertEqual(len(set(re.findall(r"^\s+sha=([0-9a-f]{64}) ;;$", script, re.M))), 3)


if __name__ == "__main__":
    unittest.main()

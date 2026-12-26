import unittest

from quickstart_from_readme import commands


class Commands(unittest.TestCase):
    def test_the_clone_is_skipped_and_the_rest_run_in_order(self):
        readme = "# x\n## Quickstart\ntext\n```sh\ngit clone https://example/x.git\ncd ContextOS\n./examples/a.sh\n\n./examples/b.sh\n```\n## Next\n```sh\nnot me\n```\n"
        self.assertEqual(commands(readme), ["./examples/a.sh", "./examples/b.sh"])

    def test_the_source_block_is_chosen_over_the_release_archive_block(self):
        readme = "## Quickstart\n```sh\ntag=v1\ncurl x\n```\n```sh\ngit clone https://example/x.git\ncd ContextOS\n./examples/a.sh\n```\n"
        self.assertEqual(commands(readme), ["./examples/a.sh"])

    def test_a_quickstart_without_a_source_block_has_no_commands(self):
        readme = "## Quickstart\n```sh\ncurl x\n```\n## Next\n```sh\ngit clone y\n./z.sh\n```\n"
        self.assertEqual(commands(readme), [])


if __name__ == "__main__":
    unittest.main()

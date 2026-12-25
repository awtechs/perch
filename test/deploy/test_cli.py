import pathlib
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch

CLI = str(pathlib.Path(__file__).parents[2] / 'deploy/perch')


class CommandTests(unittest.TestCase):
    def test_unknown_arguments_do_not_launch_systemd(self):
        with patch.object(sys, 'argv', [CLI, 'upgrade', 'other']), patch.object(subprocess, 'call') as run:
            with self.assertRaisesRegex(SystemExit, 'Usage'):
                runpy.run_path(CLI)
            run.assert_not_called()

    def test_systemd_failure_is_reported(self):
        with patch.object(sys, 'argv', [CLI, 'upgrade']), patch('os.geteuid', return_value=0), patch.object(subprocess, 'call', return_value=1) as run:
            with self.assertRaisesRegex(SystemExit, 'Upgrade failed'):
                runpy.run_path(CLI)
            run.assert_called_once_with(['/usr/bin/systemctl', 'start', 'perch-update.service'])

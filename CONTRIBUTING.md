# Contributing

Open an issue describing the observed problem or proposed improvement, without tokens, IP history or private logs. Submit focused pull requests with the affected Ubuntu/Python versions and relevant checks.

The runtime uses the Python standard library. Keep resource use bounded, preserve exact owner/chat authorization and avoid adding arbitrary shell execution.

Run `python3 -m unittest discover -s tests -v` and shell syntax checks from the README. Existing tests use temporary files; they must work without root or access to Telegram. Installation and firewall integration need a disposable dedicated Linux VM, not a production proxy.

Document changes to commands, file locations, migration, security boundaries and external monitoring requirements. Never claim that an on-host process can send outage alerts while its host is offline.

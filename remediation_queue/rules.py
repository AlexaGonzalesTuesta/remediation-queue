"""Plain-language titles, fix guidance and effort for each scanner rule.

Effort is in points: 1 = config or version bump, 2 = small code change plus a
test, 3 = change that needs a design decision or a data migration.
"""

# Import-only findings: the dangerous call site is already reported on its own line.
IMPORT_ONLY = {"B403", "B404"}

# Bandit rules that overlap with detect-secrets on the same line.
SECRET_RULES = {"B105", "B106", "B107"}

BANDIT = {
    "B101": ("Input check uses assert, which is stripped in optimized builds",
             "Replace assert with an explicit if-check that raises ValueError.", 1),
    "B104": ("Server binds to every network interface",
             "Bind to 127.0.0.1 locally and let the load balancer expose the service.", 1),
    "B105": ("Session signing key is hard-coded in source",
             "Load the key from the secrets manager at startup and rotate the current value.", 2),
    "B113": ("Outbound HTTP call has no timeout",
             "Pass timeout=(3, 10) so a slow ledger cannot hang the worker.", 1),
    "B201": ("Flask debug mode is on, which exposes an interactive console",
             "Remove debug=True and read debug only from a local-only environment variable.", 1),
    "B301": ("Queue messages are unpickled, so a crafted message runs code",
             "Switch the message format to JSON and validate it against a schema.", 3),
    "B306": ("Temp file name can be hijacked between creation and use",
             "Use tempfile.NamedTemporaryFile(delete=False) instead of mktemp.", 1),
    "B311": ("Non-cryptographic random used for sampling",
             "Acceptable for report sampling; use secrets.SystemRandom if the sample is ever security relevant.", 1),
    "B324": ("Passwords hashed with MD5",
             "Hash with bcrypt or argon2 and re-hash each user at next sign-in.", 3),
    "B403": ("pickle module imported",
             "Remove the import once messages move to JSON.", 1),
    "B404": ("subprocess module imported",
             "Keep only if needed; call it with a list of arguments, never a shell string.", 1),
    "B501": ("TLS certificate check disabled on calls to the ledger",
             "Remove verify=False and trust the internal CA bundle instead.", 1),
    "B506": ("YAML loaded with the unsafe loader",
             "Use yaml.safe_load.", 1),
    "B602": ("Client name is passed into a shell command",
             "Call subprocess.run with a list of arguments and shell=False.", 2),
    "B608": ("Sign-in query is built from user input (SQL injection)",
             "Use a parameterized query with ? placeholders.", 2),
}

ROTATE_FIX = ("Rotate the credential now, move it to the secrets manager, and "
              "purge it from git history.")
ROTATE_EFFORT = 2

DEPENDENCY_FIX = "Upgrade {package} from {version} to {fixed_in} and run the service's tests."
DEPENDENCY_FIX_NONE = "No fixed version yet. Remove {package} or isolate the service until a fix ships."

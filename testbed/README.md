# testbed

Scan targets for developing and testing mcpscan.

## vulnerable_server/

**Intentionally insecure. Do not deploy. Do not copy from it.**

Every credential in it is fake and clearly marked (`sk-FAKE-TESTBED-...`). Every
hostname is a documentation domain. Nothing in it touches a real system.

It exists so each rule has something to fire on. Running the scanner against it
should report all 10 rules.

## secure_server/

The same five capabilities written correctly: command allowlist, parameterised
SQL, path confinement, host allowlist, constrained parameter types, honest tool
annotations, secrets from the environment, generic error messages.

The scanner must report **zero** findings here. This fixture is what catches
false positives, and it matters at least as much as the vulnerable one.

#!/usr/bin/env python3
#
# Copyright (c) 2026-present The Tidecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Prevent reintroduction of legacy project naming in active VirtualCoin surfaces."""

import os
import re
import subprocess
import sys


ACTIVE_PATHS = (
    "src",
    "ci",
    "contrib",
    "doc",
    "share",
    "test/README.md",
    "test/functional/README.md",
    "test/functional/test-shell.md",
    "test/functional/data/README.md",
)

EXCLUDE_PATHSPECS = (
    # Translation catalogs intentionally preserve upstream source text fragments.
    ":(exclude)src/qt/locale/**",
    ":(exclude)doc/release-notes/**",
)

FORBIDDEN_PATTERNS = (
    (re.compile(r"\bbitcoin\.conf\b"), "Use virtualcoin.conf"),
    # Avoid flagging source file references like src/virtualcoind.cpp.
    (re.compile(r"\bbitcoind\b(?!\.cpp\b)"), "Use virtualcoind"),
    (re.compile(r"\bbitcoin-cli\b"), "Use virtualcoin-cli"),
    (re.compile(r"\bbitcoin-qt\b"), "Use virtualcoin-qt"),
    (re.compile(r"\bbitcoin-tx\b"), "Use virtualcoin-tx"),
    (re.compile(r"\bbitcoin-wallet\b"), "Use virtualcoin-wallet"),
    (re.compile(r"\bbitcoin-util\b"), "Use virtualcoin-util"),
    (re.compile(r"\bbitcoin-chainstate\b"), "Use virtualcoin-chainstate"),
    # Match datadir path segment ".bitcoin" but ignore hostnames like en.bitcoin.it.
    (re.compile(r"(?<![A-Za-z0-9])\.bitcoin\b"), "Use VirtualCoin datadir naming"),
    (re.compile(r"/etc/bitcoin\b"), "Use /etc/virtualcoin"),
    (re.compile(r"/var/lib/bitcoind\b"), "Use /var/lib/virtualcoind"),
    (re.compile(r"org\.bitcoin(?:\.bitcoind)?\b"), "Use org.virtualcoin.* identifiers"),
    (re.compile(r"/Applications/Bitcoin-Qt\b"), "Use /Applications/VirtualCoin-Qt"),
    (re.compile(r"/Bitcoin/"), "Use VirtualCoin-branded paths"),
)



# Historical documents retain their original project identity.
HISTORICAL_FILES = {
    "CHANGELOG.upstream.md",
    "doc/historical/upstream-whitepaper.md",
    "doc/release-notes-upstream.md",
    "doc/design/falcon-verification-upstream.md",
}

# Exact reviewed lines, scoped to their original file.
TIDE_ALLOWED_LINES = {'AGENTS.md': ('fork of Tidecoin, derived from Bitcoin Core.',),
 'CONTRIBUTING.md': ('git fetch https://github.com/tidecoin/tidecoin  # Fetch the latest upstream '
                     'commit',),
 'README.md': ('post-quantum cryptocurrency fork of Tidecoin,',
               'VirtualCoin is derived from Tidecoin and Bitcoin Core.',
               'Original Tidecoin source:',
               'https://github.com/tidecoin/tidecoin'),
 'SECURITY.md': ('Tidecoin, which is derived from Bitcoin Core.',
                 'The upstream Tidecoin security contacts are not VirtualCoin',
                 'applicable licenses of Tidecoin, Bitcoin Core, PQClean,'),
 'contrib/debian/copyright': ('Upstream-Name: Tidecoin',
                              'Upstream-Contact: The Tidecoin developers',
                              'https://github.com/tidecoin/tidecoin/issues',
                              'Source: https://github.com/tidecoin/tidecoin',
                              '2020-2026, The Tidecoin developers',
                              'Tidecoin-era contributors, listed in the release notes or the git '
                              'log.'),
 'contrib/devtools/README.md': ('Provides utilities for managing copyright headers of `The '
                                'Tidecoin Core',
                                'Updates all the copyright headers of `The Tidecoin Core '
                                'developers` which were',
                                '// Copyright (c) <firstYear>-<lastYear> The Tidecoin Core '
                                'developers',
                                '// Copyright (c) <firstYear>-<lastModifiedYear> The Tidecoin Core '
                                'developers',
                                '// Copyright (c) <year> The Tidecoin Core developers',
                                '// Copyright (c) <year>-<lastModifiedYear> The Tidecoin Core '
                                'developers',
                                'Inserts a copyright header for `The Tidecoin Core developers` at '
                                'the top of the',
                                'If the file already has a copyright for `The Tidecoin Core '
                                'developers`, the'),
 'contrib/seeds/test_makeseeds.py': ('"/Tidecoin:1.0.0/",',
                                     'crawler_line("3.1.1.7:28755", "/Tidecoin:1.0.0/"),'),
 'contrib/verify-commits/pre-push-hook.sh': ('if ! [[ "$2" =~ '
                                             '^(git@)?(www.)?github.com(:|/)(tidecoin|tidecoinfoundation)/tidecoin(.git)?$ '
                                             ']]; then',),
 'doc/productivity.md': ('When reviewing historical Tidecoin upstream pull requests, it may make '
                         'sense to add the following section to your `.git/config` file:',
                         'url = git@github.com:tidecoin/tidecoin.git'),
 'doc/release-notes.md': ('Tidecoin and Bitcoin Core source code.',),
 'doc/whitepaper.md': ('from Tidecoin and Bitcoin Core. It combines the UTXO',
                       'VirtualCoin is derived from Tidecoin and Bitcoin Core.',
                       '- Tidecoin: https://github.com/tidecoin/tidecoin'),
 'llms.txt': ('VirtualCoin is derived from Tidecoin and Bitcoin Core.',
              'Tidecoin: https://github.com/tidecoin/tidecoin'),
 'src/leveldb/db/db_test.cc': ('TEST(DBTest, GetIdenticalSnapshots) {',),
 'src/pq/VERSIONS.toml': ('owner = "Tidecoin developers"',
                          'owner = "Tidecoin developers"',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for Falcon-512 clean '
                          'implementation."',
                          'reason = "Expose deterministic keygen, route RNG/fips202 includes to '
                          'Tidecoin-local adapters, require exact compressed signatures in strict '
                          'verification, release signing SHAKE contexts on encoding failure, and '
                          'clear key-generation/signing workspaces including sampler and PRNG '
                          'temporaries."',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for Falcon-1024 clean '
                          'implementation."',
                          'reason = "Expose deterministic keygen, route RNG/fips202 includes to '
                          'Tidecoin-local adapters, require exact compressed signatures in strict '
                          'verification, release signing SHAKE contexts on encoding failure, and '
                          'clear key-generation/signing workspaces including sampler and PRNG '
                          'temporaries."',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for ML-DSA-44 clean '
                          'implementation."',
                          'reason = "Expose deterministic keygen API, route RNG to the Tidecoin '
                          'adapter, and clear key-generation/signing workspaces and lower-level '
                          'sampling, packing and multiplication temporaries; make signed '
                          'coefficient construction and byte truncation explicit without changing '
                          'encoded results."',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for ML-DSA-65 clean '
                          'implementation."',
                          'reason = "Expose deterministic keygen API, route RNG to the Tidecoin '
                          'adapter, and clear key-generation/signing workspaces and lower-level '
                          'sampling, packing and multiplication temporaries; make signed '
                          'coefficient construction and byte truncation explicit without changing '
                          'encoded results."',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for ML-DSA-87 clean '
                          'implementation."',
                          'reason = "Expose deterministic keygen API, route RNG to the Tidecoin '
                          'adapter, and clear key-generation/signing workspaces and lower-level '
                          'sampling, packing and multiplication temporaries; make signed '
                          'coefficient construction and byte truncation explicit without changing '
                          'encoded results."',
                          'owner = "Tidecoin developers"',
                          'summary = "Tidecoin integration adaptations for ML-KEM-512 clean '
                          'implementation."',
                          'reason = "Route includes to Tidecoin-local adapters and expose C++-safe '
                          'declarations used by local transport wrappers; clear owned seed, key, '
                          'noise and multiplication workspaces, and make modular narrowing and '
                          'mask conversions explicit."',
                          'owner = "Tidecoin developers"',
                          'notes = "Tidecoin-maintained SHAKE/FIPS202 primitives derived from '
                          'PQClean."',
                          'notes = "Tidecoin-maintained, PQClean-derived Falcon-512 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-maintained, PQClean-derived Falcon-1024 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-maintained, PQClean-derived ML-DSA-44 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-maintained, PQClean-derived ML-DSA-65 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-maintained, PQClean-derived ML-DSA-87 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-maintained, PQClean-derived ML-KEM-512 clean '
                          'implementation with Tidecoin integration deltas."',
                          'notes = "Tidecoin-native RNG bridge consumed by vendored PQ code. Not '
                          'treated as a vendor component."'),
 'src/pq/falcon-1024/pqclean.c': ('/* Tidecoin requires the exact compressed encoding, without '
                                  'trailing bytes. */',),
 'src/pq/falcon-512/pqclean.c': ('/* Tidecoin requires the exact compressed encoding, without '
                                 'trailing bytes. */',),
 'src/pq/falcon512.c': ('* Tidecoin 0.18.3 src/codec.cpp, commit',
                        '* See oldtidecoin src/common.cpp.'),
 'src/pq/patches/falcon-1024-local-adaptations.patch': ('+    /* Tidecoin requires the exact '
                                                        'compressed encoding, without trailing '
                                                        'bytes. */',),
 'src/pq/patches/falcon-512-local-adaptations.patch': ('+    /* Tidecoin requires the exact '
                                                       'compressed encoding, without trailing '
                                                       'bytes. */',),
 'src/pq/upstream/README.md': ('Tidecoin maintains its own PQ source. This directory preserves the '
                               'relevant',
                               'implementation licenses and upstream Makefiles. It contains no '
                               'Tidecoin changes.',
                               "also reconstructed. Its original contents match Tidecoin's "
                               'imported header'),
 'src/qt/locale/virtualcoin_ca.ts': ('<translation type="unfinished">Avís: això pot pagar la '
                                     'tarifa addicional en reduir les sortides de canvi o afegint '
                                     'entrades, quan sigui necessari. Pot afegir una nova sortida '
                                     "de canvi si encara no n'hi ha. Aquests canvis poden filtrar "
                                     'la privadesa.</translation>',),
 'src/qt/locale/virtualcoin_da.ts': ('<translation type="unfinished">Blokdatabasen indeholder en '
                                     'blok, som ser ud til at være fra fremtiden. Dette kan '
                                     'skyldes, at din computers dato og tid ikke er sat korrekt. '
                                     'Genopbyg kun blokdatabasen, hvis du er sikker på, at din '
                                     'computers dato og tid er korrekt</translation>',),
 'src/qt/locale/virtualcoin_et.ts': ('<translation type="unfinished">Vali aadress müntide '
                                     'vastuvõtmiseks</translation>',
                                     '<translation type="unfinished">Need on sinu VirtualCoin '
                                     'aadressid maksete saatmiseks. Ennem müntide saatmist '
                                     'kontrolli alati summat ja makse saaja '
                                     'aadressi.</translation>',
                                     '<translation type="unfinished">Vali liideses ning müntide '
                                     'saatmisel kuvatav vaikimisi alajaotus.</translation>',
                                     '<translation type="unfinished">Müntide '
                                     'saatmine</translation>',
                                     '<translation type="unfinished">Müntide saatmise '
                                     'kinnitamine</translation>',
                                     '<translation type="unfinished">Müntide '
                                     'saatmine</translation>'),
 'src/qt/locale/virtualcoin_nb.ts': ('<translation type="unfinished">Lommeboken er '
                                     '&lt;b&gt;kryptert&lt;/b&gt; og for tiden &lt;b&gt;låst '
                                     'opp&lt;/b&gt;</translation>',
                                     '<translation type="unfinished">Lommeboken er '
                                     '&lt;b&gt;kryptert&lt;/b&gt; og for tiden '
                                     '&lt;b&gt;låst&lt;/b&gt;</translation>',
                                     '<translation type="unfinished">Advarsel: Gebyroverslag er '
                                     'ikke tilgjengelig for tiden.</translation>',
                                     '<translation type="unfinished">Blokkdatabasen inneholder en '
                                     'blokk som ser ut til å være fra fremtiden. Dette kan være '
                                     'fordi dato og tid på din datamaskin er satt feil. '
                                     'Gjenopprett kun blokkdatabasen når du er sikker på at dato '
                                     'og tid er satt riktig.</translation>'),
 'src/qt/locale/virtualcoin_no.ts': ('<translation type="unfinished">Passordet som ble skrevet inn '
                                     'for dekryptering av lommeboken er feil. Det inneholder et '
                                     'nulltegn (dvs. en null byte). Hvis passordet ble satt med en '
                                     'versjon av denne programvaren før 25.0, prøv igjen med bare '
                                     'tegnene frem til – men ikke inkludert – det første '
                                     'nulltegnet. Hvis dette lykkes, vennligst sett et nytt '
                                     'passord for å unngå dette problemet i '
                                     'fremtiden.</translation>',),
 'src/qt/locale/virtualcoin_sv.ts': ('<translation type="unfinished">Lösenordet som angavs för '
                                     'plånboksavkrypteringen är felaktigt. Det innehåller ett '
                                     'nolltecken (det vill säga en nollbyte). Om lösenordet '
                                     'ställdes in med en tidigare version av denna programvara '
                                     'före version 25.0, försök igen med endast tecknen upp till - '
                                     'men inte inklusive - det första nolltecknet. Om detta '
                                     'lyckas, vänligen ställ in ett nytt lösenord för att undvika '
                                     'detta problem i framtiden.</translation>',
                                     '<translation type="unfinished">Minst %1 GB data kommer att '
                                     'sparas i den här katalogen, och de växer över '
                                     'tiden.</translation>',
                                     '<translation type="unfinished">Blockdatabasen innehåller ett '
                                     'block som verkar vara från framtiden. Detta kan vara på '
                                     'grund av att din dators datum och tid är felaktiga. Bygg '
                                     'bara om blockdatabasen om du är säker på att datorns datum '
                                     'och tid är korrekt</translation>'),
 'src/qt/macnotificationhandler.mm': ('@implementation NSBundle(returnCorrectIdentifier)',),
 'src/test/data/falcon512_legacy_wif.json': ('"provenance": "Public test key from '
                                             'tidecoin-testkeys, seed '
                                             '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, '
                                             'index 0, scheme 7. WIFs exported by the verbatim '
                                             'v0.18.3 EncodeSecret and Base58 functions at '
                                             '7b525367e9ea1b614aa380a52394f0e3d3878aa9, with an '
                                             'adapter for raw CKey accessors and SHA256d; not a '
                                             'historical user backup or old-node executable '
                                             'run.",',),
 'src/test/psbt_pqhd_origin_tests.cpp': ('const std::string old_id{"tidecoin"};',),
 'src/test/util_tests.cpp': ('historical_hasher << std::string{"Tidecoin Signed Message:\\n"} << '
                             'message;',),
 'src/util/strencodings.h': ('struct IntIdentity',
                             'template<int frombits, int tobits, bool pad, typename O, typename '
                             'It, typename I = IntIdentity>'),
 'test/functional/data/wallet_migration/manifest.json': ('"datadir_used": '
                                                         '"/tmp/tide_fixture_seed0183",',),
 'test/functional/tool_wallet.py': ('old_magic = b"TIDECOIN_CORE_WALLET_DUMP,1\\n"',
                                    '\'Got "TIDECOIN_CORE_WALLET_DUMP", \'')}


# Intentional historical transaction-domain rejection test.
TIDE_ALLOWED_LINES["test/functional/feature_witness_v1_hashtypes.py"] = (
    "historical_domain = b'TidecoinSighashV1_512'",
)


# Historical PSBT namespace isolation fixture.
TIDE_ALLOWED_LINES["test/functional/wallet_pqhd_psbt.py"] = (
    "historical_prefix = b'\\xfc\\x08tidecoin\\x01'",
)

TIDE_COPYRIGHT_PATTERN = re.compile(
    r"(?:(?://|#|\*)\s*)?Copyright\s+\(c\)\s+"
    r"(?:(?:\d{4})(?:-(?:\d{4}|present))?\s+)?"
    r"(?:The\s+)?Tidecoin(?:\s+Core)?\s+developers",
    re.IGNORECASE,
)


def is_allowed_tide_line(path, line):
    content = line.strip()

    if TIDE_COPYRIGHT_PATTERN.fullmatch(content):
        return True

    return content in TIDE_ALLOWED_LINES.get(path, ())


def legacy_tide_violations():
    violations = []

    files = subprocess.check_output(
        ["git", "ls-files", "-z"],
        text=True,
        encoding="utf8",
    ).split("\0")

    for path in files:
        if "tide" in path.lower():
            violations.append(
                f"{path}: legacy project filename"
            )

    result = subprocess.run(
        ["git", "grep", "-n", "-I", "-i", "-e", "tide", "--", "."],
        capture_output=True,
        text=True,
        encoding="utf8",
        errors="replace",
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr)

    for entry in result.stdout.splitlines():
        path, number, line = entry.split(":", 2)

        if path in HISTORICAL_FILES:
            continue

        if path.startswith("doc/release-notes/"):
            continue

        if path == "test/lint/lint-virtualcoin-naming.py":
            continue

        if not is_allowed_tide_line(path, line):
            violations.append(
                f"{path}:{number}: review legacy naming: {line.strip()}"
            )

    return violations



def list_files() -> list[str]:
    cmd = ["git", "ls-files", "--", *ACTIVE_PATHS, *EXCLUDE_PATHSPECS]
    return subprocess.check_output(cmd, text=True, encoding="utf8").splitlines()


def main() -> None:
    violations: list[str] = []
    for path in list_files():
        if not os.path.exists(path):
            # Deleted/renamed files may still appear in ls-files in a dirty tree.
            continue
        with open(path, encoding="utf8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                for pattern, hint in FORBIDDEN_PATTERNS:
                    if pattern.search(line):
                        violations.append(f"{path}:{line_no}: {hint}: {line.rstrip()}")

    violations.extend(legacy_tide_violations())

    if violations:
        print("Legacy project naming detected in active VirtualCoin surfaces:\n")
        print("\n".join(violations))
        sys.exit(1)

    print("PASS: VirtualCoin naming policy verified.")


if __name__ == "__main__":
    main()

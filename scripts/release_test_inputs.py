"""Compare release test inputs, allowing only version and prose preparation."""
import hashlib
import re
import subprocess


def git(*args):
    return subprocess.check_output(['git', *args])


def version_neutral(path, data):
    # Only syq's own package/workspace version and internal path-dependency
    # pins are ignored, never third-party dependency versions or other
    # package/build metadata. Keep all other bytes for comparison.
    if path == 'Cargo.toml':
        def replace_section_version(blob, header_pattern):
            section = re.search(header_pattern, blob)
            if not section:
                return blob, False
            neutral, count = re.subn(rb'(?m)^version = "[0-9]+\.[0-9]+\.[0-9]+"$',
                                     b'version = "RELEASE"', section[0])
            if count != 1:
                return blob, False
            return blob[:section.start()] + neutral + blob[section.end():], True

        updated, matched_workspace = replace_section_version(
            data, rb'(?ms)^\[workspace\.package\]\n.*?(?=^\[|\Z)')
        if matched_workspace:
            ws_deps = re.search(rb'(?ms)^\[workspace\.dependencies\]\n.*?(?=^\[|\Z)', updated)
            if ws_deps:
                neutral_deps = re.sub(
                    rb'(?m)^(syq-[a-z0-9_-]+ = \{ version = ")[0-9]+\.[0-9]+\.[0-9]+(", path = "crates/[^"]+" \})$',
                    rb'\g<1>RELEASE\g<2>',
                    ws_deps[0],
                )
                updated = updated[:ws_deps.start()] + neutral_deps + updated[ws_deps.end():]
            return updated
        updated, _ = replace_section_version(data, rb'(?ms)^\[package\]\n.*?(?=^\[|\Z)')
        return updated

    def neutralize_lock_package(match):
        block = match[0]
        if re.search(rb'(?m)^source = ', block):
            return block
        neutral, count = re.subn(rb'(?m)^version = "[0-9]+\.[0-9]+\.[0-9]+"$',
                                 b'version = "RELEASE"', block)
        return neutral if count == 1 else block

    return re.sub(
        rb'(?ms)^\[\[package\]\]\nname = "syq(?:-[a-z0-9_-]+)?"\n.*?(?=^\[\[package\]\]|\Z)',
        neutralize_lock_package,
        data,
    )


EXAMPLE_PAGES = {"docs/mappings.md", "docs/automation.md", "docs/commands/map.md"}


def prose(path):
    return (path in {'README.md', 'CHANGELOG.md', 'RELEASING.md', 'CONTRIBUTING.md', 'AGENTS.md',
                     'PRINCIPLES.md'}
            or path.startswith('.github/release-notes/') and path.endswith('.md')
            # Agent skills hold guidance moved out of AGENTS.md; they are not test inputs.
            or path.startswith(('.claude/skills/', '.agents/skills/')) and path.endswith('.md')
            or path.startswith('docs/') and path.endswith('.md') and path not in EXAMPLE_PAGES)


def fingerprint(commit, *, native=False):
    result = hashlib.sha256()
    for record in git('ls-tree', '-rz', commit).split(b'\0'):
        if not record:
            continue
        metadata, raw_path = record.split(b'\t', 1)
        mode, kind, oid = metadata.split()
        path = raw_path.decode()
        if mode == b'100644' and kind == b'blob' and (prose(path) or native and path in EXAMPLE_PAGES):
            continue
        if path in ('Cargo.toml', 'Cargo.lock') and kind == b'blob':
            oid = hashlib.sha256(version_neutral(path, git('cat-file', 'blob', oid.decode()))).hexdigest().encode()
        result.update(mode + b' ' + kind + b' ' + oid + b'\t' + raw_path + b'\0')
    return result.hexdigest()


def candidates(commit, *, native=False):
    """Contiguous first-parent ancestors with the same tested inputs, newest first."""
    expected = fingerprint(commit, native=native)
    for ancestor in git('rev-list', '--first-parent', commit).decode().splitlines():
        if fingerprint(ancestor, native=native) != expected:
            break
        yield ancestor


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('commit')
    parser.add_argument('--equivalent-to')
    parser.add_argument('--native', action='store_true', help='exclude separately tested documentation examples')
    args = parser.parse_args()
    if args.equivalent_to:
        raise SystemExit(0 if fingerprint(args.commit, native=args.native) == fingerprint(args.equivalent_to, native=args.native) else 1)
    print('\n'.join(candidates(args.commit, native=args.native)))

"""Compare release test inputs, allowing only version and prose preparation."""
import hashlib
import re
import subprocess


def git(*args):
    return subprocess.check_output(['git', *args])


VERSION = rb'[0-9]+\.[0-9]+\.[0-9]+'
# The sections that can hold syq's own version: the workspace's, else the
# root package's.
VERSION_SECTIONS = (rb'(?ms)^\[workspace\.package\]\n.*?(?=^\[|\Z)',
                    rb'(?ms)^\[package\]\n.*?(?=^\[|\Z)')


def release_version(manifest):
    """syq's own version in a root Cargo.toml, and the span of its line."""
    for pattern in VERSION_SECTIONS:
        section = re.search(pattern, manifest)
        if not section:
            continue
        lines = list(re.finditer(rb'(?m)^version = "(' + VERSION + rb')"$', section[0]))
        if len(lines) == 1:
            line = lines[0]
            return line[1], (section.start() + line.start(), section.start() + line.end())
    return None, None


def version_neutral(path, data, version):
    # Only syq's own version is ignored: the workspace or root package version,
    # the internal crates' pins and lock entries when they equal it. A pin or
    # lock entry that differs from it, and third-party versions, stay part of
    # the comparison, as do all other package and build metadata.
    if version is None:
        return data
    if path == 'Cargo.toml':
        _, span = release_version(data)
        data = data[:span[0]] + b'version = "RELEASE"' + data[span[1]:]
        dependencies = re.search(rb'(?ms)^\[workspace\.dependencies\]\n.*?(?=^\[|\Z)', data)
        if not dependencies:
            return data
        neutral = re.sub(
            rb'(?m)^(syq-[a-z0-9_-]+)( = \{ version = "=?)' + re.escape(version)
            + rb'(", path = "crates/\1" \})$',
            rb'\g<1>\g<2>RELEASE\g<3>',
            dependencies[0],
        )
        return data[:dependencies.start()] + neutral + data[dependencies.end():]

    def neutralize_lock_package(match):
        block = match[0]
        if re.search(rb'(?m)^source = ', block):
            return block
        neutral, count = re.subn(rb'(?m)^version = "' + re.escape(version) + rb'"$',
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
    entries = []
    for record in git('ls-tree', '-rz', commit).split(b'\0'):
        if record:
            metadata, raw_path = record.split(b'\t', 1)
            entries.append((*metadata.split(), raw_path))
    manifest = next((git('cat-file', 'blob', oid.decode()) for _, kind, oid, raw_path in entries
                     if raw_path == b'Cargo.toml' and kind == b'blob'), b'')
    version, _ = release_version(manifest)
    for mode, kind, oid, raw_path in entries:
        path = raw_path.decode()
        if mode == b'100644' and kind == b'blob' and (prose(path) or native and path in EXAMPLE_PAGES):
            continue
        if path in ('Cargo.toml', 'Cargo.lock') and kind == b'blob':
            data = git('cat-file', 'blob', oid.decode())
            oid = hashlib.sha256(version_neutral(path, data, version)).hexdigest().encode()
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

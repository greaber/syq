"""What a command should leave at the destination, worked out from what was there before it."""
import re
import unicodedata

from .trees import join, parent_of

UMASK = 0o022
PARTIAL = re.compile(rb"\.(syq-tmp|syq-swap|syq-s3|syq-owner)[-.]")


def temporary(path):
    return any(PARTIAL.search(name) for name in path.split(b"/"))


def exactly(path):
    return path


def folded(path):
    """As tmpfs with `casefold` compares names."""
    def one(name):
        try:
            return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name.decode()).casefold()).encode()
        except UnicodeDecodeError:
            return name
    return b"/".join(one(name) for name in path.split(b"/"))


class Expect:
    """Paths are those of the destination, as `Op.canon` spells them."""

    def __init__(self):
        self.final = {}  # path -> what may be there afterwards, as `identity` gives it
        self.fails = []  # reasons why the command must not succeed
        self.prune = set()  # what goes once the copy has succeeded
        self.maybe = set()  # what may stay or go
        self.origin = {}  # path -> source path of everything the copy selects
        self.claims = {}  # path -> all sources of that name, of which `origin` has one
        self.written = set()  # whose contents the copy writes
        self.blocked = set()  # what is in the way of a part of the copy
        self.either = {}  # path -> further sources that are one with the first there
        self.skipped = set()  # selected, but not copied (special files)


def identity(seen):
    return (seen.kind, seen.sum)


def ignored(op, rel, is_dir):
    """Our own small reading of the few patterns that op.ignore holds, last match wins."""
    verdict = False
    for pattern in op.ignore:
        negated = pattern.startswith(b"!")
        body = pattern[1:] if negated else pattern
        dirs_only = body.endswith(b"/")
        body = body.rstrip(b"/")
        if dirs_only and not is_dir:
            continue
        anchored = body.startswith(b"/")
        body = body.lstrip(b"/")
        name = rel if anchored else rel.rpartition(b"/")[2]
        if name.endswith(body[1:]) if body.startswith(b"*") else name == body:
            verdict = not negated
    return verdict


def tree_ignored(op, rel, is_dir):
    """Also when a directory above is ignored, since those are not entered."""
    parts = rel.split(b"/")
    for n in range(1, len(parts)):
        if ignored(op, b"/".join(parts[:n]), True):
            return True
    return ignored(op, rel, is_dir)


def select(op, src):
    """What the command names: {destination path: source path}, the directories pruning looks at,
    names claimed twice, {destination path: kind} of what is left out, names of which the
    destination cannot tell several apart, and all sources of each name."""
    wanted, scopes, clashes, left_out, either, claims = {}, [], [], {}, {}, {}

    def add(to, path):
        to = op.canon(to)
        claims.setdefault(to, set()).add(path)
        if to in wanted:
            kinds = {src[path].kind == "dir", src[wanted[to]].kind == "dir"}
            if kinds == {True}:
                op.merged.add(path)
                return
            if kinds == {False} and op.canon is not exactly:
                either.setdefault(to, set()).add(path)
                if op.verb != "mv":
                    return
            clashes.append((to, path, wanted[to]))
        wanted[to] = path

    if op.mapping is not None:
        for path, to in op.mapping:
            add(join(op.place, to), path)
        scopes.append((op.canon(op.place), b""))
        return wanted, scopes, clashes, left_out, either, claims
    for form, path in op.sources:
        if form == "in":
            base, target = path, op.place
        else:
            name = path.rpartition(b"/")[2]
            base, target = path, op.place if op.exact else join(op.place, name)
            if src[path].kind != "dir":
                add(target, path)
                continue
            add(target, path)
        scopes.append((op.canon(target), base))
        prefix = base + b"/" if base else b""
        for sub in sorted(src):
            if not sub.startswith(prefix) or sub == base:
                continue
            rel = sub[len(prefix):]
            to = join(target, rel)
            if tree_ignored(op, rel, src[sub].kind == "dir"):
                left_out[op.canon(to)] = src[sub].kind
                continue
            if op.min_size is not None and src[sub].kind != "dir" and (
                    src[sub].kind != "file" or src[sub].size < op.min_size):
                left_out[op.canon(to)] = src[sub].kind
                continue
            add(to, sub)
    return wanted, scopes, clashes, left_out, either, claims


def same_time(op, a, b):
    if op.coarse:
        return abs(a - b) < 2 * 10**9
    return a // 10**9 == b // 10**9 if op.verb == "rsync" else a == b


def linkable(op, to, new, mode=None):
    """Contents of the files in earlier snapshots that may stand in for this one, which
    gets this `mode` if that is known."""
    if new.kind != "file" or op.compare not in ("metadata", "size") or op.hash_or_copy:
        return set()
    out = set()
    mode = new.mode if op.permissions else mode
    prefix = op.canon(op.place) + b"/" if op.place else b""
    for snapshot in op.snapshots:
        old = snapshot.get(to[len(prefix):]) if to.startswith(prefix) else None
        if old is not None and old.kind == "file" and (old.size, old.mtime) == (new.size, new.mtime):
            if mode is None or old.mode == mode:
                out.add(identity(old))
    return out


def expect(op, src, dst):
    out = Expect()
    dst = dst or {}
    wanted, scopes, clashes, left_out, out.either, out.claims = select(op, src)
    for path, seen in dst.items():
        out.final[path] = {identity(seen)}
    if clashes and not all(a == b for _, a, b in clashes):
        out.fails.append(f"two sources for {clashes[0]}")
    blocked, newer = out.blocked, set()  # `newer` than the source, and so kept
    # The way to the place itself.
    place = op.canon(op.place)
    parts = place.split(b"/") if place else []
    for n in range(1, len(parts) + (0 if op.exact else 1)):
        path = b"/".join(parts[:n])
        if path in dst and dst[path].kind != "dir":
            if op.exists != "keep":
                out.fails.append(f"{path} is in the way")
            blocked.add(path)
        elif path not in dst:
            out.final[path] = {("dir", "")}
    if op.mapping is not None:
        # The directories above an entry are made as well, whether listed or not.
        for to in sorted(wanted):
            parts = to.split(b"/")
            for n in range(len(place.split(b"/")) + 1 if place else 1, len(parts)):
                path = b"/".join(parts[:n])
                if any(path.startswith(b + b"/") for b in blocked) or path in blocked:
                    break
                if path in wanted:
                    if path in dst and dst[path].kind != "dir":
                        break  # it is in the way, see below
                    continue
                if path not in dst:
                    out.final[path] = {("dir", "")}
                elif dst[path].kind != "dir":
                    blocked.add(path)
                    if op.exists == "keep":
                        out.maybe.add(b"FAIL?")
                    else:
                        out.fails.append(f"{path} is no directory")
    for to in sorted(wanted):
        path = wanted[to]
        new, old = src[path], dst.get(to)
        out.origin[to] = path
        if any(to.startswith(b + b"/") for b in blocked) or to in blocked:
            continue
        if new.kind == "fifo" and not op.specials:
            out.skipped.add(to)
            if op.verb == "mv":
                out.fails.append(f"{path} is left out")
            continue
        if new.kind == "dir":
            if old is None:
                out.final[to] = {("dir", "")}
            elif old.kind != "dir":
                blocked.add(to)
                if op.exists == "keep":
                    out.maybe.add(b"FAIL?")
                else:
                    out.fails.append(f"{to} is no directory")
            continue
        if old is not None and old.kind == "dir":
            if op.exists == "keep":
                out.maybe.add(b"FAIL?")
            else:
                out.fails.append(f"{to} is a directory")
            continue
        wants = identity(new)
        replaces_file = old is not None and old.kind == "file"  # whose mode it may take over
        others = linkable(op, to, new, None if replaces_file else new.mode & 0o777 & ~UMASK)
        if old is None:
            out.final[to] = {wants} | others
            out.written.add(to)
            continue
        have = identity(old)
        if op.exists == "keep":
            continue
        if op.exists == "error":
            out.fails.append(f"{to} exists")
            continue
        both = new.kind == "file" and old.kind == "file"
        if both:
            if op.compare == "size":
                same = new.size == old.size
            elif op.compare == "metadata" and not op.hash_or_copy:
                same = new.size == old.size and same_time(op, new.mtime, old.mtime)
            else:
                same = have == wants
        else:
            same = have == wants
        if op.exists == "error-if-different":
            if have != wants and not same:
                out.fails.append(f"{to} differs")
                continue
            if same:
                out.final[to] = {have, wants} if op.hardlinks else {have}
            continue
        # `syq rsync -u` replaces whatever is no file, and `syq cp` keeps anything newer.
        if op.exists == "update-if-older" and (both or op.verb == "cp"):
            # Through a mount, syq may see only its seconds.
            least = old.mtime // 10**9 * 10**9 if op.coarse else old.mtime
            if least > new.mtime:
                out.final[to] = {have}
                newer.add(to)
                continue
            if old.mtime > new.mtime:
                out.final[to] = {have, wants} | others
                continue
        if same:
            # Linked names may bring the contents of the first one along, and a file whose
            # metadata has to change can be rewritten.
            either = op.hardlinks or op.permissions or op.keep_mtime or op.coarse
            out.final[to] = {have, wants} | others if either else {have}
        else:
            out.final[to] = {wants} | others
            if have != wants:
                out.written.add(to)
        if op.verb == "mv" and old.ino == new.ino:
            out.fails.append(f"{to} is its own source")
    if op.hardlinks and op.compare in ("metadata", "size"):
        # The first name that seems unchanged decides what the others are linked to.
        groups = {}
        for to, path in out.origin.items():
            if src[path].kind == "file" and src[path].nlink > 1 and to in out.final and to not in newer:
                groups.setdefault(src[path].ino, []).append(to)
        for names in groups.values():
            allowed = set().union(*(out.final[to] for to in names))
            for to in names:
                # What is there stays under these policies, linked or not.
                if to not in dst or op.exists in ("update", "update-if-older"):
                    out.final[to] = allowed
    for to, others in out.either.items():
        # One of several names that are one there wins, or a conflict is reported.
        if to in out.final:
            out.final[to] = out.final[to] | {identity(src[p]) for p in others}
            out.written.discard(to)
    if op.prune:
        keep = set(wanted) | set(left_out)
        for path in list(keep):
            while path:
                keep.add(path)
                path = parent_of(path)
        for path in dst:
            for target, _ in scopes:
                prefix = target + b"/" if target else b""
                if not path.startswith(prefix) or path == target:
                    continue
                rel = path[len(prefix):]
                if tree_ignored(op, rel, dst[path].kind == "dir"):
                    continue
                if left_out.get(path) == "dir" and dst[path].kind != "dir" and path not in wanted:
                    out.maybe.add(path)  # "d1/" keeps a directory, but not a file of that name
                    continue
                if path in keep or any(path.startswith(k + b"/") for k in left_out):
                    continue
                if any(path.startswith(b + b"/") for b in blocked):
                    continue
                out.prune.add(path)
        # What holds something that stays has to stay.
        for path in dst:
            if path in out.prune and not temporary(path):
                continue
            if path in out.prune:
                out.prune.discard(path)
                out.maybe.add(path)
            up = parent_of(path)
            while up:
                if up in out.prune:
                    out.prune.discard(up)
                    if path in out.maybe:
                        out.maybe.add(up)
                up = parent_of(up)
    for path in dst:
        if temporary(path) and path not in wanted:
            out.maybe.add(path)
    return out

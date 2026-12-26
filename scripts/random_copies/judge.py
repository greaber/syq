"""What must hold after a command, whether it succeeded, failed or met changes of its source."""
import collections

from .commands import nested
from .model import expect, identity, linkable, same_time, temporary

UMASK = 0o022
# Failures that a random command can deserve although the model does not foresee them.
REFUSALS = ("same entry", "map to the same destination", "refusing to clobber", "both claim",
            "look like the same file")


def refused(text):
    return any(refusal in text for refusal in REFUSALS)


class Judge:
    """The judging part of a `Case`. `before` holds the source, the destination and what is
    outside it as they were; `after_src` and `after_dst` are what the command left."""

    def judge_surroundings(self, code, outside):
        """What holds for every command."""
        wrong = ["it hangs"] if code == "hangs" else []
        if not alike(self.before[2], outside):
            wrong.append("something outside the destination changed: " + differences(self.before[2], outside))
        return wrong

    def judge_success(self, model, after_src, after_dst, second=False):
        """`second`: the command ran again to finish what an interrupted one began."""
        op, wrong, (src, dst, _) = self.op, [], self.before
        if model.fails:
            wrong.append("succeeded although " + model.fails[0])
        for path in sorted(model.final):
            now, source = after_dst.get(path), src.get(model.origin.get(path))
            if path in model.prune:
                if now is not None:
                    wrong.append(f"{path} was not pruned")
            elif now is None:
                if path not in model.maybe:
                    wrong.append(f"{path} is missing, source {source}")
            elif identity(now) not in model.final[path]:
                if path in model.origin or path not in model.maybe:
                    wrong.append(f"{path} is {now}, was {dst.get(path)}, source {source}")
            elif path in model.written and now.kind == "file":
                wrong += self.judge_new_file(path, source, now, second)
        for path, now in after_dst.items():
            if path not in model.final and not (temporary(path) and second):
                wrong.append(f"{path} appeared: {now}")
        wrong += self.judge_metadata(model, after_dst)
        if op.hardlinks and not second and not self.fat:
            wrong += self.judge_links(model, after_dst)
        if op.verb != "mv":
            return wrong + self.judge_source(src, after_src)
        moved = set(model.origin.values())
        for path in src:
            if path in after_src and path in moved:
                wrong.append(f"source {path} is still there")
            elif path in after_src and differ(src[path], after_src[path]):
                wrong.append(f"source {path} changed: {src[path]} -> {after_src[path]}")
            elif path not in after_src and path not in moved | op.merged:
                wrong.append(f"source {path} went too")
        return wrong

    def judge_new_file(self, path, source, now, second):
        """The time and mode of a file whose contents the copy wrote."""
        op, wrong = self.op, []
        if op.hardlinks:
            return []  # it can be a link to a file that was right already
        exact = same_time(op, now.mtime, source.mtime) if op.coarse else now.mtime == source.mtime
        if not exact and not (second and op.in_place):
            wrong.append(f"{path}: time {now.mtime}, source {source.mtime}")
        chosen = op.permissions or path not in self.before[1]
        if chosen and not self.fat and not second and op.verb != "mv":
            mode = source.mode if op.permissions else source.mode & 0o777 & ~UMASK
            if now.mode != mode:
                wrong.append(f"{path}: mode {now.mode:o}, wanted {mode:o}")
        return wrong

    def judge_metadata(self, model, after_dst):
        """Asked for, it has to be right on files whose contents did not change, too."""
        op, wrong, (src, dst, _) = self.op, [], self.before
        if self.fat or op.coarse or op.exists != "update" or (op.verb == "rsync" and op.hardlinks):
            return []
        for path, origin in model.origin.items():
            want, now = src[origin], after_dst.get(path)
            if want.kind != "file" or want.nlink > 1 or path in model.either:
                continue
            if now is None or now.kind != "file":
                continue
            if op.permissions and now.mode != want.mode:
                wrong.append(f"{path}: mode {now.mode:o}, source {want.mode:o}, was {dst.get(path)}")
            if op.keep_mtime and not same_time(op, now.mtime, want.mtime):
                wrong.append(f"{path}: time {now.mtime}, source {want.mtime}, was {dst.get(path)}")
        return wrong

    def judge_links(self, model, after_dst):
        if self.op.exists in ("keep", "update-if-older") or model.skipped:
            return []
        src, groups = self.before[0], collections.defaultdict(set)
        for path, origin in model.origin.items():
            if src[origin].kind == "file" and src[origin].nlink > 1 and path in after_dst:
                groups[src[origin].ino].add(after_dst[path].ino)
        return [f"hard link group {ino} became {seen}" for ino, seen in groups.items()
                if len(seen) != 1 and ino not in seen]

    def judge_source(self, src, after_src):
        return [] if alike(src, after_src) else ["the source changed: " + differences(src, after_src)]

    def judge_failure(self, model, src, dst, after_src, after_dst):
        """Nothing may be damaged or lost: each file is as it was, or as it was to become."""
        op, wrong = self.op, []
        for path in dst.keys() | after_dst.keys():
            was, now, origin = dst.get(path), after_dst.get(path), model.origin.get(path)
            if now is None:
                if path in model.prune:
                    if op.prune and not op.prune_before and (missing := self.missing(model, src, after_dst)):
                        wrong.append(f"{path} was pruned although {missing} was not copied")
                elif path not in model.maybe:
                    wrong.append(f"{path} is gone after a failure, was {was}")
                continue
            if temporary(path):
                continue
            # A file written where it is can be left with any contents.
            if now.kind == "file" and path in model.written and op.in_place and (
                    was is None or op.in_place == "update"):
                continue
            allowed = set(model.final.get(path, ()))
            if was is not None:
                allowed.add(identity(was))
            if identity(now) not in allowed:
                wrong.append(f"{path} is {now} after a failure, was {was}, source {src.get(origin)}")
        if op.verb != "mv":
            return wrong + self.judge_source(src, after_src)
        copies = collections.defaultdict(list)
        for path, origin in model.origin.items():
            copies[origin].append(path)
        for path, was in src.items():
            now = after_src.get(path)
            if now is not None:
                if identity(now) != identity(was):
                    wrong.append(f"source {path} changed: {was} -> {now}")
            elif was.kind != "dir" and not any(
                    to in after_dst and identity(after_dst[to]) == identity(was) for to in copies[path]):
                wrong.append(f"source {path} is gone, and not at {copies[path]}: {was}")
        return wrong

    def missing(self, model, src, after_dst, only=None):
        """Something that was to be copied and is not there, of everything or `only` one path."""
        for path, origin in model.origin.items() if only is None else [(only, model.origin[only])]:
            if origin not in src or path in model.skipped or any(nested(path, b) for b in model.blocked):
                continue
            now = after_dst.get(path)
            if now is None or identity(now) not in {*model.final.get(path, ()), identity(src[origin])}:
                return path
        return None

    def judge_changes(self, model, fault, code):
        """Somebody changed the source meanwhile: the kind of result, and what is wrong."""
        op, (src, dst, _) = self.op, self.before
        after_src, after_dst, outside = self.look()
        wrong = self.judge_surroundings(code, outside)
        for path, origin in model.origin.items():
            now, rested = after_dst.get(path), origin in after_src and not differ(src[origin], after_src[origin])
            if now is None:
                if code == 0 and rested and op.verb != "mv" and self.missing(model, src, after_dst, path):
                    wrong.append(f"{path} is missing, source {src[origin]}")
                continue
            # Two sources of one name do not collide if one goes before syq looks.
            claims = {claim for claim in model.claims[path] if src[claim].kind == "file"}
            if now.kind != "file" or not claims or fault.touched & claims or op.in_place:
                continue
            if op.hardlinks and any(src[claim].nlink > 1 for claim in claims):
                continue
            versions = {dst[path].sum} if path in dst else set()
            for claim in claims:
                versions |= {src[claim].sum, *fault.versions.get(claim, [])}
                versions |= {contents for _, contents in linkable(op, path, src[claim])}
            if now.sum not in versions:
                wrong.append(f"{path} is no version of {' or '.join(map(str, sorted(claims)))}: {now}")
        if op.verb == "mv":
            wrong += self.lost_versions(model, fault, after_src, after_dst)
            return "moved" if code == 0 else "failure", wrong
        kind = "ok" if code == 0 else "failure"
        trusts_time = op.compare == "size" or (op.in_place == "update" and op.compare == "metadata")
        if op.exists != "update" or op.new or trusts_time:
            return kind, wrong
        named = [path for _, path in op.sources] + [path for path, _ in op.mapping or ()]
        if any(path and path not in after_src for path in named):
            return "source gone", wrong
        # The source rests now, so the same command has to copy what it is.
        code, text = self.execute()
        self.say(f"again: exit {code}\n{text[:3000]}")
        final_src, final, outside = self.look()
        wrong += ["again: " + w for w in self.judge_surroundings(code, outside)]
        again = expect(op, after_src, after_dst)
        if code != 0:
            wrong += ["again: " + w for w in self.judge_failure(again, after_src, after_dst, final_src, final)]
            return "failure" if again.fails or refused(text) else "failure, and again", wrong
        for path, origin in again.origin.items():
            new, was, between, now = after_src[origin], dst.get(path), after_dst.get(path), final.get(path)
            if now is None and self.missing(again, after_src, final, path):
                wrong.append(f"again: {path} is missing, source {new}")
            if now is None or new.kind != "file" or (op.hardlinks and new.nlink > 1):
                continue
            # A file that seems unchanged by its size and time is left alone.
            # Two versions made shortly after another can look the same there, too.
            earlier = (was, between) if op.verb == "rsync" or op.coarse or self.fat else (was,)
            if any(old is not None and old.kind == "file" and old.size == new.size and
                   same_time(op, old.mtime, new.mtime) for old in earlier):
                continue
            if now.sum != new.sum and identity(now) not in linkable(op, path, new):
                wrong.append(f"again: {path} is {now}, source {new}, was {between} in between")
        return kind, wrong

    def lost_versions(self, model, fault, after_src, after_dst):
        """Files that are gone from the source without their last version having arrived."""
        src, places, wrong = self.before[0], collections.defaultdict(list), []
        for path, claims in model.claims.items():
            for claim in claims:
                places[claim].append(path)
        for path in src.keys() | set(fault.landed):
            if path in after_src or path in fault.touched | fault.removed:
                continue
            if path in src and src[path].kind == "dir":
                continue
            last = fault.landed.get(path) or src[path].sum
            copies = places[path] or [self.moved_to(path)]
            if last not in [after_dst[to].sum for to in copies if to in after_dst]:
                wrong.append(f"the last version of {path} is lost")
        return wrong

    def moved_to(self, path):
        """Where a file goes that came into the source during the copy."""
        op = self.op
        for form, base in op.sources:
            if not base or path.startswith(base + b"/"):
                name = b"" if form == "in" or op.exact else base.rpartition(b"/")[2]
                rel = path[len(base) + 1:] if base else path
                return op.canon(b"/".join(part for part in (op.place, name, rel) if part))
        return None


def alike(a, b):
    return a.keys() == b.keys() and not any(differ(a[path], b[path]) for path in a)


def differ(a, b):
    return a is None or b is None or identity(a) != identity(b) or a.mode != b.mode or \
        (a.kind != "dir" and a.mtime != b.mtime)


def differences(a, b):
    paths = [path for path in sorted(a.keys() | b.keys()) if differ(a.get(path), b.get(path))]
    return "; ".join(f"{path}: {a.get(path)} -> {b.get(path)}" for path in paths[:4])

"""Reproducible, synthetic workloads. No timings or fixtures from user copies."""
import random


KIB = 1024
MIB = 1024 * KIB


def job(files, sizes=(4096,), **costs):
    return dict(files=files, sizes=list(sizes), **costs)


# These cases also run against a real local binary. read_us delays a source
# pread64, write_us delays entry into the publication syscall and stamp_us
# delays setting the staged file's timestamp before publication.
CALIBRATION = {
    "warm": [job(4096)],
    "read-511": [job(511, read_us=60_000)],
    "read-512": [job(512, read_us=60_000)],
    "read-513": [job(513, read_us=60_000)],
    "short-slow": [job(512, read_us=240_000)],
    "balanced-short": [job(512, read_us=35_000, stamp_us=35_000)],
    "read-medium": [job(2048, read_us=60_000)],
    "read-long": [job(4096, read_us=180_000)],
    "write": [job(1024, write_us=5_000)],
    "write-repeat": [job(8192, write_us=4_000)] * 2,
    "mixed": [job(2048, [KIB, 4096, 32 * KIB, 64 * KIB])],
    "medium": [job(256, [512 * KIB])],
    "large": [job(4, [32 * MIB])],
}


def local(files=8192, **changes):
    return job(files, **({"read_us": 150_000, "jitter_pct": 15} | changes))


def suite(name, samples, first_seed):
    fast = local(16384)
    constrained = local(16384, read_slots=24, contention_pct=60)
    # Compare a good retreat on a permanent plateau to a mistaken long hold
    # when capacity reopens. A later pause can also hit a different trial.
    bottleneck = local(read_slots=32, read_us=125_000, jitter_pct=10,
                       setup_us=80_000, contention_pct=50)
    interrupted = local(read_us=130_000, jitter_pct=10)
    # Nothing at the destination yet.
    first = local(4096, read_us=60_000, new=True)
    crowds = first | {"read_us": 20_000, "contention_pct": 60}
    recovery = {
        "limited": [bottleneck],
        "reopened": [bottleneck | {"change": [4_500_000, 128]}],
        "uninterrupted": [interrupted],
        "pause": [interrupted | {"stalls": [[1_300_000, 2_300_000]]}],
        "late-pause": [interrupted | {"stalls": [[2_400_000, 3_400_000]]}],
    }
    if name == "smoke":
        return {key: CALIBRATION[key] for key in ("read-511", "read-512", "read-medium")} | {
            "plateau": [local(read_slots=32)],
        } | recovery
    if name == "calibration":
        return CALIBRATION
    if name == "matrix":
        return CALIBRATION | recovery | {
            "independent": [fast],
            "plateau": [local(read_slots=32)],
            "shared-bandwidth": [local(read_bps=768 * KIB)],
            "contention": [constrained],
            "late-collapse": [local(read_slots=128, contention_pct=140)],
            "stragglers": [local(straggler_every=53, straggler_us=1_900_000)],
            "independent-writes": [local(read_us=800, write_us=80_000)],
            "slow-writer": [local(read_us=800, write_us=80_000, write_slots=12)],
            "both-slow": [local(read_us=85_000, write_us=120_000, write_slots=32)],
            "mixed-delays": [job(8192, [KIB, 8 * KIB, 12 * KIB, 64 * KIB], read_us=40_000,
                                  read_bps=12 * MIB, write_bps=16 * MIB, jitter_pct=30)],
            "cold-source": [local(read_us=12_000, read_slots=8, straggler_every=13,
                                  straggler_us=180_000)],
            "scan-gap": [local(read_us=10_000, scan_us=1_400, scan_gap_us=2_000_000)],
            "slow-setup": [local(setup_us=1_100_000, setup_gap_us=10_000)],
            "ssh-setup": [local(16384, ssh=True, read_us=24_000, setup_us=850_000,
                                setup_gap_us=30_000, read_slots=48)],
            "loss": [local(change=[1_400_000, 12], contention_pct=25)],
            "lift": [local(read_slots=36, change=[4_000_000, 192])],
            "intermittent": [local(stalls=[[i, i + 400_000] for i in range(900_000, 16_000_000, 2_200_000)])],
            "first-copy": [first],
            "first-crowded": [first | {"read_slots": 8, "contention_pct": 60}],
            "first-few": [first | {"files": 300, "read_slots": 2, "contention_pct": 60}],
            "first-then-update": [first, first | {"new": False}],
            # The first copy ends just after it found that 16 workers beat 5.
            "first-small-then-update": [first | {"files": 565, "read_us": 8_000},
                                        first | {"files": 8_192, "read_us": 8_000, "new": False}],
            # Storage that serves two requests at once, and with larger files a
            # few workers that fill the bandwidth.
            "first-few-then-update": [first | {"files": 300, "read_slots": 2, "contention_pct": 40},
                                      first | {"files": 1_000, "read_slots": 2, "contention_pct": 40, "new": False}],
            "first-large-then-update": [
                first | {"files": 300, "sizes": [32 * KIB], "read_us": 5_000, "read_bps": 10 * MIB},
                first | {"sizes": [KIB], "read_us": 5_000, "read_bps": 10 * MIB, "new": False}],
            # Storage pauses while the first copy tries more workers.
            "first-paused-then-update": [first | {"files": 30_000, "stalls": [[250_000, 750_000]]},
                                         first | {"new": False}],
            # The next copies find storage that serves less.
            "first-stale-high": [crowds, crowds | {"files": 32_768, "read_slots": 32},
                                 crowds | {"new": False, "read_slots": 32}],
            "repeat": [fast, fast],
            "stale-high": [fast, constrained, constrained],
            "stale-low": [constrained, fast, fast],
        }
    if name == "holdout":
        # Separate, deliberately different combinations. Do not select
        # parameters on this set and then quote it as independent evidence.
        return {
            "edge": [local(519, read_us=197_000, jitter_pct=43)],
            "ragged": [local(3571, read_us=109_000, straggler_every=37, straggler_us=650_000)],
            "backpressure": [local(7500, read_slots=71, write_slots=19, write_us=73_000)],
            "delayed-lift": [local(13331, read_slots=29, change=[8_300_000, 151],
                                   setup_us=180_000, scan_gap_us=900_000)],
            "interrupted": [local(6151, stalls=[[1_625_000, 2_105_000], [5_050_000, 5_770_000]])],
            "congested": [local(9279, read_slots=101, contention_pct=85, read_bps=3 * MIB)],
            "remote-mix": [job(6700, [1024, 12288, 32768], ssh=True, setup_us=124_000,
                                read_us=31_000, write_us=25_000, write_slots=26)],
            "stale": [local(15000, read_us=195_000), local(6600, read_slots=17, contention_pct=105)],
        }
    if name != "random":
        raise ValueError(f"unknown suite {name}")
    cases = {}
    for i in range(first_seed, first_seed + samples):
        rng = random.Random(i)
        delay = rng.randint(8_000, 300_000)
        case = local(rng.choice([511, 512, 513, 1024, 2048, 4096, 8192, 16384]),
                     read_us=delay, jitter_pct=rng.randrange(60),
                     setup_us=rng.randint(1_000, 200_000),
                     read_slots=rng.choice([0, 0, 16, 32, 48, 96, 128]),
                     write_us=rng.choice([100, 100, delay // 4, delay]),
                     write_slots=rng.choice([0, 0, 16, 64]), contention_pct=rng.randrange(101))
        if rng.randrange(3) == 0:
            at = rng.randint(650_000, 6_000_000)
            case["stalls"] = [[at, at + rng.randint(100_000, 1_500_000)]]
        if rng.randrange(3) == 0:
            case["change"] = [rng.randint(2_000_000, 8_000_000), rng.randint(8, 200)]
        cases[f"random-{i}"] = [case]
    return cases


def simulated(spec):
    """Fixed background costs shared by all virtual arms, never estimated per count."""
    defaults = dict(read_us=80, write_us=120, setup_us=5_000, setup_gap_us=3_000,
                    read_bps=500 * MIB, write_bps=350 * MIB)
    # A slow publication in one directory can serialize across workers.
    if "write_us" in spec and "read_us" not in spec:
        defaults["write_slots"] = 2
    return defaults | spec

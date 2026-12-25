use super::*;

const MIB: u64 = 1 << 20;

fn options(upload: bool) -> Options {
    let argv: &[&str] = if upload {
        &["cp", "--src-fd", "0", "--to", "s3://b", "--as", "k"]
    } else {
        &["cp", "k", "--from", "s3://b", "--as-fd", "1"]
    };
    let argv: Vec<_> = argv.iter().map(Into::into).collect();
    let args = crate::cli::Args::parse_args(&argv).unwrap();
    args.storage.options.unwrap()
}
/// As if there were no lack of memory, whatever the machine has.
const PLENTY: u64 = 1 << 40;
fn with_requests(
    options: &Options,
    streams: usize,
    fixed: Option<usize>,
    ceiling: Option<usize>,
) -> Window {
    Window::with_memory(options, streams, streams, fixed, ceiling, PLENTY)
}
fn window(options: &Options, streams: usize) -> Arc<Window> {
    Arc::new(with_requests(options, streams, None, None))
}
/// How many parts a stream asks for before any is done.
fn count(share: &Share, may: impl Fn(usize) -> bool) -> usize {
    let mut asked = Vec::new();
    while may(asked.len()) {
        asked.push(share.ask(async {}));
    }
    asked.len()
}
fn asked(share: &Share) -> usize {
    count(share, |asked| share.may_ask(asked, 0, 0))
}
fn read(share: &Share) -> usize {
    count(share, |asked| share.may_read(asked))
}

#[tokio::test(start_paused = true)]
async fn helper_connections_limit_streamed_bodies_before_admission() {
    use std::time::Duration;
    use tokio::time::timeout;

    // A standalone --as-fd or --src-fd keeps the usual range parallelism.
    assert!(Window::batch_connections(1, 1).is_none());
    assert_eq!(
        Window::batch_connections(20, 13)
            .unwrap()
            .available_permits(),
        13
    );
    let mut window = with_requests(&options(false), 4, None, None);
    window.helper = Window::batch_connections(4096, 1);
    window
        .requests
        .configure_callbacks(4096, Some((Duration::from_millis(150), 1)));
    assert_eq!(
        (window.requests.limit(), window.requests.capacity()),
        (64, 4096)
    );
    // A single unacknowledged PUT cannot block all other streamed bodies.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            timeout(Duration::from_secs(1), window.data_request(PATH_BUFFER + 1))
                .await
                .unwrap(),
        );
    }
    let wait = window.data_request(MIB);
    tokio::pin!(wait);
    assert!(timeout(Duration::from_secs(128), &mut wait).await.is_err());
    // The long wait should not tie up a request. All the remaining
    // permits can serve short bodies.
    let mut short = Vec::new();
    for _ in held.len()..64 {
        short.push(
            timeout(Duration::from_secs(1), window.data_request(PATH_BUFFER))
                .await
                .unwrap(),
        );
    }
    drop(held);
    let next = timeout(Duration::from_secs(1), wait).await.unwrap();
    drop(next);
    assert_eq!(window.helper.as_ref().unwrap().available_permits(), 8);
}

#[test]
fn streams_share_the_limit_and_the_memory() {
    assert_eq!(part_size(&options(false)), 4 * MIB);
    assert_eq!(part_size(&options(true)), 16 * MIB);
    assert_eq!(most_parts_in(&options(false), PLENTY), 64);
    assert_eq!(most_parts_in(&options(true), PLENTY), 16);
    let one = window(&options(false), 1);
    assert_eq!((one.requests.limit(), one.requests.capacity()), (8, 64));
    assert_eq!(one.free(), 256 * MIB);
    let share = one.enter();
    assert_eq!((asked(&share), read(&share)), (10, 9));
    // One slow request leaves room for others, but only for so many.
    assert!(share.may_ask(1, 14, 0) && !share.may_ask(1, 15, 0));
    // Each part that waits for the reader takes the place of another request.
    assert!(share.may_ask(2, 0, 7) && !share.may_ask(2, 0, 8));
    // A small download takes one request.
    assert_eq!(download_part(&options(false), 8 * MIB), 8 * MIB);
    assert_eq!(download_part(&options(false), 8 * MIB + 1), 4 * MIB);
    // It does with a larger part size as well, but not with a smaller one.
    let mut chosen = options(false);
    chosen.automatic_part_size = false;
    for (part, small) in [(1024 * MIB, 8 * MIB), (5 * MIB, 5 * MIB)] {
        chosen.part_size = part;
        assert_eq!(download_part(&chosen, 6 * MIB), small);
        assert_eq!(download_part(&chosen, 9 * MIB), part);
    }
    one.requests.set_limit(64);
    assert_eq!((asked(&share), read(&share)), (64, 64));

    let four = window(&options(false), 4);
    // Each has room for a part of its own beside what they share.
    assert_eq!((four.requests.limit(), four.requests.capacity()), (32, 256));
    assert_eq!(four.free(), (1 << 30) - 4 * 8 * MIB);
    let first = four.enter();
    assert_eq!(asked(&first), 40);
    // It may go on to use what others leave: here, all they could have.
    let others = [four.enter(), four.enter(), four.enter()];
    assert_eq!((asked(&first), read(&first)), (40, 33));
    let busy: Vec<_> = (0..24).map(|_| others[0].ask(async {})).collect();
    assert_eq!(read(&first), 9);
    let more: Vec<_> = (0..24).map(|_| others[1].ask(async {})).collect();
    // However much they use, each has an equal share.
    assert_eq!((asked(&first), read(&first)), (10, 9));
    drop((busy, more));
    assert_eq!(read(&first), 33);
    let many = window(&options(true), 256);
    // Between buckets of one service, some streams are downloads.
    let mut both = options(true);
    both.route = Route::ServerCopy {
        source_bucket: "a".into(),
    };
    assert_eq!(window(&both, 4).requests.capacity(), 256);
    // The larger parts of uploads leave room for no more than 64.
    assert_eq!((many.requests.limit(), many.free()), (64, 1 << 30));
}

#[test]
fn settings_of_the_user_keep_their_meaning() {
    let mut large = options(true);
    (large.part_size, large.automatic_part_size) = (128 * MIB, false);
    assert_eq!(part_size(&large), 128 * MIB);
    assert_eq!(window(&large, 1).free(), 512 * MIB);
    assert_eq!(most_parts_in(&large, PLENTY), 4);
    // Four for each stream, one of them its own, but no more than 64.
    assert_eq!(window(&large, 8).free(), (32 - 8) * 128 * MIB);
    assert_eq!(window(&large, 32).free(), (64 - 32) * 128 * MIB);
    large.route = Route::Download;
    assert_eq!(part_size(&large), 128 * MIB);

    let mut fixed = options(true);
    (fixed.concurrency, fixed.automatic_concurrency) = (32, false);
    let window_of_32 = window(&fixed, 1);
    let share = window_of_32.enter();
    assert_eq!(read(&share), 32);
    assert_eq!(window_of_32.requests.limit(), 32);
    assert_eq!(window_of_32.free(), 512 * MIB);
    // As many parts at once bring as much as before, in downloads as well.
    fixed.route = Route::Download;
    assert_eq!(part_size(&fixed), 16 * MIB);
    fixed.route = Route::Upload;
    assert_eq!(window_of_32.requests.capacity(), 32);
    // It is one for each stream.
    assert_eq!(window(&fixed, 2).requests.limit(), 64);
    fixed.concurrency = 4;
    assert_eq!(window(&fixed, 16).requests.limit(), 64);
    fixed.concurrency = 32;
    // A smaller count of requests still holds, whether fixed or capped.
    for (fixed_requests, ceiling) in [(Some(3), None), (None, Some(3)), (Some(9), Some(3))] {
        let window = with_requests(&fixed, 1, fixed_requests, ceiling);
        assert_eq!(window.requests.capacity(), 3);
    }
    let capped = with_requests(&options(true), 1, None, Some(1));
    assert_eq!(
        (capped.requests.limit(), capped.requests.capacity()),
        (1, 1)
    );

    // Half of the memory that is available, or as much as streams always took.
    let single = options(true);
    for (available, limit) in [(4096, 256), (300, 150), (100, 64)] {
        assert_eq!(memory(&single, 1, 1, available * MIB), limit * MIB);
    }
    assert_eq!(memory(&single, 4, 4, 1024 * MIB), 512 * MIB);
    assert_eq!(memory(&options(false), 4, 4, 256 * MIB), 128 * MIB);
    // With less, each stream still has room for a part of its own beside three
    // for any of them, so that none waits for another.
    for (upload, streams, least) in [
        (true, 1, 4 * 16),
        (true, 4, 4 * 16 + 3 * 16),
        (true, 32, 32 * 16 + 3 * 16),
        (false, 1, 8 + 3 * 4),
        (false, 4, 4 * 8 + 3 * 4),
        (false, 32, 32 * 8 + 3 * 4),
    ] {
        let options = options(upload);
        assert_eq!(memory(&options, streams, streams, MIB), least * MIB);
        let window = Window::with_memory(&options, streams, streams, None, None, MIB);
        let own = window.own.available_permits();
        assert_eq!(own, if streams == 1 { 0 } else { streams });
    }
    assert_eq!(memory(&large, 4, 4, MIB), (4 + 3) * 128 * MIB);
    assert_eq!(memory(&large, 4, 4, 1 << 40), 2048 * MIB);
    assert_eq!(memory(&large, 1, 1, 100 * MIB), 512 * MIB);
    let mut tigris = options(false);
    tigris.endpoint = Some("https://t3.storage.dev".into());
    assert_eq!(part_size(&tigris), 16 * MIB);
    // With few requests, each brings more, as many as four did before.
    let mut few = options(false);
    for (most, part) in [(1, 16), (2, 16), (4, 16), (5, 13), (8, 8), (16, 4), (32, 4)] {
        few.concurrency = most;
        assert_eq!(
            (part_size(&few), most_parts_in(&few, PLENTY)),
            (part * MIB, most)
        );
    }
    few.concurrency = 2;
    let share = window(&few, 1).enter();
    assert_eq!((asked(&share), read(&share)), (2, 2));
}

/// Two streams whose readers have stopped hold all the memory they can get. A
/// third still moves on, part by part.
#[tokio::test]
async fn streams_that_stand_still_leave_others_room_for_a_part() {
    use futures_util::FutureExt;
    let mut options = options(false);
    (options.part_size, options.automatic_part_size) = (32 * MIB, false);
    let window = window(&options, 3);
    let stopped = [window.enter(), window.enter()];
    let mut held = Vec::new();
    for share in stopped.iter().cycle() {
        match share.room(32 * MIB).now_or_never() {
            Some(room) => held.push(room.unwrap()),
            None => break,
        }
    }
    // 768 MiB without the part that is kept for the third.
    assert_eq!(held.len(), 23);
    let third = window.enter();
    for _ in 0..3 {
        let room = third.room(32 * MIB).now_or_never().unwrap().unwrap();
        assert!(third.room(32 * MIB).now_or_never().is_none());
        drop(room);
    }
}

#[tokio::test]
async fn known_short_streams_do_not_each_need_a_full_part() {
    let options = options(true);
    let part = part_size(&options);
    assert_eq!(buffer_size(part, 17 * 1024), UNIT);
    assert_eq!(buffer_size(part, 3 * MIB + 1), 4 * MIB);
    assert_eq!(buffer_size(part, part - 1), part);
    assert_eq!(buffer_size(part, u64::MAX), part);
    // An explicit limit on both streams and objects can exceed the
    // number of full parts. These streams still all fit at once.
    let window = window(&options, 96);
    let before = window.free();
    assert!(before < 96 * part);
    let mut active = Vec::new();
    for _ in 0..96 {
        let mut share = window.enter();
        share.reserve(buffer_size(part, 3 * MIB + 1)).await.unwrap();
        active.push(share);
    }
    assert_eq!(window.free(), before - 96 * 4 * MIB);
    drop(active);
    assert_eq!(window.free(), before);
}

/// Automatic admission has grown past the original four streams. Seven
/// parts fit. The next callback must wait outside the application until
/// it too can progress, even if it takes the application lock first.
#[tokio::test]
async fn every_admitted_callback_keeps_a_reusable_part_after_growth() {
    use futures_util::FutureExt;
    for upload in [true, false] {
        let mut options = options(upload);
        let part = 64 * MIB;
        (options.part_size, options.automatic_part_size) = (part, false);
        let window = Arc::new(Window::with_memory(&options, 4, 16, None, None, 768 * MIB));
        let mut active = Vec::new();
        for _ in 0..7 {
            let mut share = window.enter();
            share.reserve(part).now_or_never().unwrap().unwrap();
            active.push(share);
        }
        let mut next = window.enter();
        assert!(next.reserve(part).now_or_never().is_none());
        let last = active.pop().unwrap();
        let waiting: Vec<_> = active
            .iter()
            .map(|s| s.room(part).now_or_never().unwrap().unwrap())
            .collect();
        for _ in 0..3 {
            let room = last.room(part).now_or_never().unwrap().unwrap();
            assert!(last.room(part).now_or_never().is_none());
            drop(room);
        }
        let bytes = last.room(part).await.unwrap().fill(vec![1]);
        drop(last);
        assert!(next.reserve(part).now_or_never().is_none());
        drop(bytes);
        next.reserve(part).now_or_never().unwrap().unwrap();
        assert_eq!(waiting.len(), 6);
        next.room(part).now_or_never().unwrap().unwrap();
    }
}

#[tokio::test]
async fn a_part_leaves_its_buffer_and_its_room_to_the_next() {
    let window = window(&options(true), 1);
    let share = window.enter();
    let all = window.free();
    let part = |room: Room| {
        let mut buffer = room.buffer().unwrap();
        buffer.extend_from_slice(&[7; 1000]);
        room.fill(buffer)
    };
    let first = part(share.room(1024).await.unwrap());
    assert_eq!(window.free(), all - UNIT);
    let place = first.as_ptr();
    drop(first);
    assert_eq!(window.free(), all);
    let second = part(share.room(1024).await.unwrap());
    assert_eq!(second.as_ptr(), place);
    // Something that goes on after its stream was given up keeps both.
    let hashed = second.clone();
    drop(second);
    assert_eq!(window.free(), all - UNIT);
    let third = part(share.room(1024).await.unwrap());
    assert_ne!(third.as_ptr(), place);
    assert_eq!(hashed, [7; 1000][..]);
}

/// Buffers that a download has left take no memory beside an upload's parts.
#[tokio::test]
async fn buffers_that_are_left_make_way_for_other_parts() {
    let window = window(&options(true), 1);
    let share = window.enter();
    let mut parts = Vec::new();
    for (count, size) in [(64, 4 * MIB), (12, 16 * MIB), (16, 4 * MIB)] {
        for _ in 0..count {
            let room = share.room(size).await.unwrap();
            let buffer = room.buffer().unwrap();
            parts.push(room.fill(buffer));
            let left = window.buffers.lock().unwrap();
            let left: u64 = left.iter().map(|buffer| buffer.capacity() as u64).sum();
            assert!(left <= window.free(), "{left} left, {} free", window.free());
        }
        if size == 4 * MIB {
            parts.clear();
            assert!(window.buffers.lock().unwrap().len() >= count);
        }
    }
}

/// The hash of a part can go on after its stream has failed. The stream that
/// comes next takes no room beside it.
#[tokio::test]
async fn a_part_that_outlives_its_stream_keeps_its_room() {
    use futures_util::FutureExt;
    let mut options = options(true);
    (options.part_size, options.automatic_part_size) = (64 * MIB, false);
    let window = window(&options, 2);
    let all = window.free() / (64 * MIB);
    let failed = window.enter();
    let room = failed.room(64 * MIB).now_or_never().unwrap().unwrap();
    let hashed = room.fill(vec![1]);
    drop(failed);
    let streams = [window.enter(), window.enter()];
    // Until neither stream gets any more.
    let take = |held: &mut Vec<Room>| {
        let mut before = usize::MAX;
        while held.len() != before {
            before = held.len();
            let rooms = streams.iter().map(|share| share.room(64 * MIB));
            held.extend(rooms.filter_map(|room| room.now_or_never()?.ok()));
        }
    };
    let mut held = Vec::new();
    take(&mut held);
    assert_eq!(held.len() as u64, all + 1);
    drop(hashed);
    take(&mut held);
    assert_eq!(held.len() as u64, all + 2);
}

/// With little memory, the rooms of streams that will not run any more are for
/// those that do.
#[tokio::test]
async fn the_last_streams_get_the_rooms_of_the_others() {
    use futures_util::FutureExt;
    let options = options(false);
    let with = |streams, in_all, available| {
        Arc::new(Window::with_memory(
            &options, streams, in_all, None, None, available,
        ))
    };
    let window = with(32, 34, 512 * MIB);
    let parts = |share: &Share| {
        // Tokio would pretend after so many that there is none, for others' sake.
        let room = || tokio::task::unconstrained(share.room(4 * MIB)).now_or_never();
        let rooms = std::iter::from_fn(room);
        rooms.map(|room| room.unwrap()).collect::<Vec<_>>().len()
    };
    let last = window.enter();
    for _ in 0..2 {
        assert_eq!(parts(&last), 1 + 3);
        drop(Ends(window.clone()));
    }
    assert_eq!(parts(&last), 1 + 3);
    // Something still uses the room of a stream that has ended.
    let ended = window.enter();
    let used = ended.room(4 * MIB).now_or_never().unwrap().unwrap();
    drop(ended);
    (0..31).for_each(|_| drop(Ends(window.clone())));
    // All of it is half of the available memory again.
    assert_eq!(window.free(), (256 - 8) * MIB);
    drop(used);
    assert_eq!(parts(&last), 1 + 62);

    // Where only one runs, no room is kept for others that could.
    for (streams, available, free) in [(32, 256, 128), (128, 256, 128), (4, 1 << 20, 1024)] {
        assert_eq!(with(streams, 1, available * MIB).free(), free * MIB);
    }

    // Parts that the user made small take no more room than they need.
    let mut small = self::options(true);
    (small.part_size, small.automatic_part_size) = (5 * MIB, false);
    small.concurrency = 2;
    let window = Window::with_memory(&small, 4, 4, None, None, 80 * MIB);
    assert_eq!(window.free(), (40 - 4 * 5) * MIB);
}

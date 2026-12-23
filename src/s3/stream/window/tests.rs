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
fn window(options: &Options, streams: usize) -> Arc<Window> {
    Arc::new(Window::new(options, streams, None, None))
}
fn free(window: &Window) -> u64 {
    window.memory.available_permits() as u64 * UNIT
}
/// How many parts a download asks for before any arrives.
fn asked(share: &Share) -> usize {
    (0..).find(|asked| !share.may_ask(*asked, 0, 0)).unwrap()
}
fn read(share: &Share) -> usize {
    (0..).find(|sending| !share.may_read(*sending)).unwrap()
}

#[test]
fn streams_share_the_limit_and_the_memory() {
    assert_eq!(part_size(&options(false)), 4 * MIB);
    assert_eq!(part_size(&options(true)), 16 * MIB);
    assert_eq!(most_parts(&options(false)), 64);
    assert_eq!(most_parts(&options(true)), 16);
    let one = window(&options(false), 1);
    assert_eq!((one.requests.limit(), one.requests.capacity()), (8, 64));
    assert_eq!(free(&one), 256 * MIB);
    let share = one.enter();
    assert_eq!((asked(&share), read(&share)), (10, 9));
    // One slow request leaves room for others, but only for so many.
    assert!(share.may_ask(1, 14, 0) && !share.may_ask(1, 15, 0));
    // Each part that waits for the reader takes the place of another request.
    assert!(share.may_ask(2, 0, 7) && !share.may_ask(2, 0, 8));
    one.requests.set_limit(64);
    assert_eq!((asked(&share), read(&share)), (64, 64));

    let four = window(&options(false), 4);
    assert_eq!((four.requests.limit(), free(&four)), (32, 1 << 30));
    let first = four.enter();
    assert_eq!(asked(&first), 40);
    let others = [four.enter(), four.enter(), four.enter()];
    assert_eq!((asked(&first), asked(&others[2])), (10, 10));
    drop(others);
    assert_eq!(asked(&first), 40);
    let many = window(&options(true), 256);
    assert_eq!((many.requests.limit(), free(&many)), (64, 1 << 30));
}

#[test]
fn settings_of_the_user_keep_their_meaning() {
    let mut large = options(true);
    (large.part_size, large.automatic_part_size) = (128 * MIB, false);
    assert_eq!(part_size(&large), 128 * MIB);
    assert_eq!(free(&window(&large, 1)), 512 * MIB);
    assert_eq!(most_parts(&large), 4);
    large.route = Route::Download;
    assert_eq!(part_size(&large), 128 * MIB);

    let mut fixed = options(true);
    (fixed.concurrency, fixed.automatic_concurrency) = (32, false);
    let window_of_32 = window(&fixed, 1);
    let share = window_of_32.enter();
    assert_eq!(read(&share), 32);
    assert_eq!(window_of_32.requests.limit(), 32);
    assert_eq!(free(&window_of_32), 512 * MIB);
    // A smaller count of requests still holds, whether fixed or capped.
    for (fixed_requests, ceiling) in [(Some(3), None), (None, Some(3)), (Some(9), Some(3))] {
        let window = Window::new(&fixed, 1, fixed_requests, ceiling);
        assert_eq!(window.requests.capacity(), 3);
    }
    let capped = Window::new(&options(true), 1, None, Some(1));
    assert_eq!(
        (capped.requests.limit(), capped.requests.capacity()),
        (1, 1)
    );

    let mut two_parts = options(false);
    two_parts.concurrency = 2;
    let share = window(&two_parts, 1).enter();
    assert_eq!((asked(&share), read(&share)), (2, 2));
}

#[tokio::test]
async fn a_part_leaves_its_buffer_and_its_room_to_the_next() {
    let window = window(&options(true), 1);
    let share = window.enter();
    let all = free(&window);
    let part = |room: Room| {
        let mut buffer = room.buffer(1024);
        buffer.reserve_exact(1024);
        buffer.extend_from_slice(&[7; 1000]);
        room.fill(buffer.into())
    };
    let first = part(share.room(1024).await.unwrap());
    assert_eq!(free(&window), all - UNIT);
    let place = first.bytes.as_ptr();
    drop(first);
    assert_eq!(free(&window), all);
    let second = part(share.room(1024).await.unwrap());
    assert_eq!(second.bytes.as_ptr(), place);
    // A request that was given up may still send it.
    let sending = second.bytes.clone();
    drop(second);
    let third = part(share.room(1024).await.unwrap());
    assert_ne!(third.bytes.as_ptr(), place);
    assert_eq!(sending, [7; 1000][..]);
}

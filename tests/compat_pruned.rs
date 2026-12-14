//! Pruned logs and older devices: an older device (the published 0.8.2 here; the release
//! was also checked against 0.8.6 the same way) and a device of this version, pulling over
//! `/weirdnet/sync/2` from a device that turned superseded entries and chunks into stubs,
//! get every current value, never receive a stub, and move their cursors past the stubs,
//! so they neither mis-apply nor stall.
use std::sync::{Arc, Mutex};

use weirdnet_net::user::{self, NodeCert};
use weirdnet_net::{Keypair, Multiaddr, WEIRDNET};
use weirdnet_net_08 as net08;
use weirdnet_sync as new;
use weirdnet_sync_082 as old;

const NOTES: &str = "notes";
const SEED: [u8; 32] = *b"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

fn user() -> Keypair {
    let mut s = SEED;
    Keypair::ed25519_from_bytes(&mut s).unwrap()
}

fn peer(k: &Keypair) -> String {
    k.public().to_peer_id().to_string()
}

fn cert(user: &Keypair, k: &Keypair, label: &str) -> NodeCert {
    WEIRDNET.certify(user, &user::user_id(&user.public()), &peer(k), label, 1).unwrap()
}

/// A certificate as the 0.8 network crate's type, which the older sync version uses.
fn old_cert(c: &NodeCert) -> net08::user::NodeCert {
    serde_json::from_value(serde_json::to_value(c).unwrap()).unwrap()
}

fn addrs(r: Vec<String>) -> Vec<Multiaddr> {
    r.into_iter().map(|s| s.parse().unwrap()).collect()
}

fn small_chunks_new() -> new::RecordOptions {
    new::RecordOptions { sealed: false, limits: new::Limits { inline_max: 1024, chunk_size: 1024, record_max: 64 * 1024, eager_chunks: true } }
}

fn small_chunks_old() -> old::RecordOptions {
    old::RecordOptions { sealed: false, limits: old::Limits { inline_max: 1024, chunk_size: 1024, record_max: 64 * 1024, eager_chunks: true } }
}

/// The latest value of every record, as each version reads it.
fn latest_new(st: &new::SyncState) -> Vec<(String, Vec<u8>)> {
    st.latest_entries(NOTES).into_iter().map(|e| (e.record_id.clone(), st.read(e).unwrap().ready().expect("complete").to_vec())).collect()
}

fn latest_old(st: &old::SyncState) -> Vec<(String, Vec<u8>)> {
    st.latest_entries(NOTES).into_iter().map(|e| (e.record_id.clone(), st.read(e).unwrap().ready().expect("complete").to_vec())).collect()
}

fn big(fill: u8, shared: &[u8]) -> Vec<u8> {
    let mut v = shared.to_vec();
    v.extend(std::iter::repeat_n(fill, 2048));
    v
}

#[test]
fn an_older_device_pulls_a_pruned_log_without_stubs_or_stalls() {
    let u = user();
    let ka = Keypair::generate_ed25519();
    let kb = Keypair::generate_ed25519();
    let kc = Keypair::generate_ed25519();
    let kd = Keypair::generate_ed25519();
    let (ca, cb, cc, cd) = (cert(&u, &ka, "pruner"), cert(&u, &kb, "old-early"), cert(&u, &kc, "old-fresh"), cert(&u, &kd, "new-fresh"));
    let mut a = new::SyncState::new(SEED.to_vec(), u.public(), ca.clone(), Some(&ka), vec![NOTES.into()]).unwrap();
    a.auto_first_rotation = false;
    a.configure(NOTES, small_chunks_new()).unwrap();
    for c in [&cb, &cc, &cd] {
        a.approve(c.clone(), 2).unwrap();
    }
    a.publish_device_key(3).unwrap();
    let old_dev = |k: &Keypair, c: &NodeCert| {
        let mut s = old::SyncState::new(SEED.to_vec(), u.public(), old_cert(c), Some(k), vec![NOTES.into()]).unwrap();
        s.auto_first_rotation = false;
        s.configure(NOTES, small_chunks_old()).unwrap();
        s.approve(old_cert(&ca), 2).unwrap();
        s.publish_device_key(3).unwrap();
        Arc::new(Mutex::new(s))
    };
    let (b, c) = (old_dev(&kb, &cb), old_dev(&kc, &cc));
    let d = {
        let mut s = new::SyncState::new(SEED.to_vec(), u.public(), cd.clone(), Some(&kd), vec![NOTES.into()]).unwrap();
        s.auto_first_rotation = false;
        s.configure(NOTES, small_chunks_new()).unwrap();
        s.approve(ca.clone(), 2).unwrap();
        s.publish_device_key(3).unwrap();
        Arc::new(Mutex::new(s))
    };
    let a = Arc::new(Mutex::new(a));
    let na = new::start_node(ka.clone(), new::node_config(true), a.clone()).unwrap();
    let nb = old::start_node(kb.clone(), old::node_config(true), b.clone()).unwrap();
    let nc = old::start_node(kc.clone(), old::node_config(true), c.clone()).unwrap();
    let nd = new::start_node(kd.clone(), new::node_config(true), d.clone()).unwrap();
    let aa = addrs(na.reachable_addrs());
    let pull_old = |st: &Mutex<old::SyncState>, n: &net08::Node<Vec<u8>, Vec<u8>>| {
        let mut last = None;
        for _ in 0..10 {
            let o = old::pull_from_shared(st, n, na.peer_id(), &aa, NOTES);
            if o.is_ok() {
                return o.applied;
            }
            last = o.error;
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("older pull failed: {last:?}");
    };
    let pull_new = |st: &Mutex<new::SyncState>, n: &weirdnet_net::Node<Vec<u8>, Vec<u8>>| {
        let mut last = None;
        for _ in 0..10 {
            let o = new::pull_from_shared(st, n, na.peer_id(), &aa, NOTES);
            if o.is_ok() {
                return o.applied;
            }
            last = o.error;
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("pull failed: {last:?}");
    };

    // B holds r1's first value before it is pruned.
    a.lock().unwrap().write(10, NOTES, "r1", b"v1").unwrap();
    assert_eq!(pull_old(&b, &nb), 1);

    let shared = vec![7u8; 1024];
    {
        let mut a = a.lock().unwrap();
        a.write(11, NOTES, "r1", b"v2").unwrap();
        a.write(12, NOTES, "r2", &big(1, &shared)).unwrap();
        a.write(13, NOTES, "r2", &big(2, &shared)).unwrap();
        a.write(14, NOTES, "r3", b"keep").unwrap();
        a.write(15, NOTES, "r1", b"v3").unwrap();
        let r = a.log.prune_superseded(&new::PrunePolicy::new([NOTES]));
        // r1 v1, r1 v2 and r2's first value, and that value's own chunk (its two 1 KiB runs of
        // 1s are one chunk; the shared first chunk stays).
        assert_eq!((r.entries, r.chunks), (3, 1), "{r:?}");
    }
    let want = vec![("r1".to_string(), b"v3".to_vec()), ("r2".to_string(), big(2, &shared)), ("r3".to_string(), b"keep".to_vec())];
    let (a_node, a_last, a_live) = {
        let a = a.lock().unwrap();
        assert_eq!(latest_new(&a), want);
        let live = a.log.iter().filter(|e| !e.is_stub()).count();
        (a.our_node.clone(), a.log.next_seq(&a.our_node) - 1, live)
    };
    let a_node_old = old::NodeId::new(a_node.0.clone());

    let check_old = |st: &Mutex<old::SyncState>, fresh: bool| {
        let st = st.lock().unwrap();
        assert!(st.log.iter().all(|e| e.value.as_ref().is_none_or(|v| v.v != u32::MAX)), "a stub reached the older device");
        assert_eq!(latest_old(&st), want);
        assert_eq!(st.log.cursor_for(&a_node_old, NOTES), a_last, "the notes cursor moved past every stub");
        assert_eq!(st.log.cursor_for(&a_node_old, &old::chunk_type(NOTES)), a_last, "the chunk cursor moved past every stub");
        if fresh {
            assert_eq!(st.log.len(), a_live, "exactly the live entries");
        }
    };

    assert!(pull_old(&b, &nb) > 0);
    check_old(&b, false);
    assert!(pull_old(&c, &nc) > 0);
    check_old(&c, true);
    assert!(pull_new(&d, &nd) > 0);
    assert_eq!(d.lock().unwrap().log.len(), a_live, "exactly the live entries");
    {
        let d = d.lock().unwrap();
        assert!(d.log.iter().all(|e| !e.is_stub()));
        assert_eq!(latest_new(&d), want);
        assert_eq!(d.log.cursor_for(&a_node, NOTES), a_last);
        assert_eq!(d.log.cursor_for(&a_node, &new::chunk_type(NOTES)), a_last);
    }

    // Nothing new: another pass applies nothing and ends.
    assert_eq!(pull_old(&b, &nb), 0);
    assert_eq!(pull_old(&c, &nc), 0);
    assert_eq!(pull_new(&d, &nd), 0);

    // A later write and prune that leaves only stubs past a puller's cursor before it.
    {
        let mut a = a.lock().unwrap();
        a.write(16, NOTES, "r3", b"keep 2").unwrap();
        a.write(17, NOTES, "r3", b"keep 3").unwrap();
        assert_eq!(a.log.prune_superseded(&new::PrunePolicy::new([NOTES])).entries, 2);
    }
    assert_eq!(pull_old(&c, &nc), 1);
    let c_r3 = latest_old(&c.lock().unwrap()).into_iter().find(|(r, _)| r == "r3").unwrap().1;
    assert_eq!(c_r3, b"keep 3");
    let a_last = a.lock().unwrap().log.next_seq(&a_node) - 1;
    assert_eq!(c.lock().unwrap().log.cursor_for(&a_node_old, NOTES), a_last);

    // If a stub ever reached an older device, it refuses to read it rather than return an
    // empty value: the stub's value format is newer than any it knows.
    let stub = a.lock().unwrap().log.iter().find(|e| e.is_stub() && e.typ == NOTES).unwrap().clone();
    let as_old: old::LogEntry = old::decode(&new::encode(&stub).unwrap()).unwrap();
    assert!(c.lock().unwrap().read(&as_old).is_err());
    assert!(a.lock().unwrap().read(&stub).is_err());
}

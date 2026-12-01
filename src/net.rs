//! "Network" for the prototype.
//!
//! The paper assumes ideal functionalities (secure / anonymous channels F_Ch, broadcast F_BC,
//! key registration F_KR). Here every channel is just a global mailbox: one party's function
//! pushes a message into a global variable and the recipient's function later pops it. All
//! parties run sequentially in one process, so no real networking or concurrency is involved.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

type Inbox = VecDeque<Box<dyn Any + Send>>;

/// Global mailboxes, keyed by (recipient, message kind).
static MAILBOX: LazyLock<Mutex<HashMap<(String, &'static str), Inbox>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// F_KR: global public-key directory (party name -> encoded public key).
pub static KEY_DIRECTORY: LazyLock<Mutex<HashMap<String, Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn send<T: Any + Send>(to: &str, kind: &'static str, msg: T) {
    MAILBOX
        .lock()
        .unwrap()
        .entry((to.to_string(), kind))
        .or_default()
        .push_back(Box::new(msg));
}

pub fn recv<T: Any + Send>(to: &str, kind: &'static str) -> T {
    try_recv(to, kind).unwrap_or_else(|| panic!("no '{kind}' message waiting for {to}"))
}

pub fn try_recv<T: Any + Send>(to: &str, kind: &'static str) -> Option<T> {
    let msg = MAILBOX
        .lock()
        .unwrap()
        .get_mut(&(to.to_string(), kind))
        .and_then(|q| q.pop_front())?;
    Some(*msg.downcast::<T>().expect("message type mismatch"))
}

/// Drain every message of a kind waiting for a party.
pub fn recv_all<T: Any + Send>(to: &str, kind: &'static str) -> Vec<T> {
    let mut out = Vec::new();
    while let Some(m) = try_recv(to, kind) {
        out.push(m);
    }
    out
}

pub fn register_key(party: &str, pk: Vec<u8>) {
    KEY_DIRECTORY.lock().unwrap().insert(party.to_string(), pk);
}

pub fn retrieve_key(party: &str) -> Option<Vec<u8>> {
    KEY_DIRECTORY.lock().unwrap().get(party).cloned()
}

pub fn reset() {
    MAILBOX.lock().unwrap().clear();
    KEY_DIRECTORY.lock().unwrap().clear();
}

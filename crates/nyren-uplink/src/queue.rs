use std::collections::VecDeque;

use nyren_proto::{EventBody, Up};

/// Outbound events and replies. When full, the oldest `signal_batch` goes first;
/// anything else is never dropped, even past the cap.
pub(crate) struct OutQueue {
    items: VecDeque<Up>,
    cap: usize,
}

fn droppable(m: &Up) -> bool {
    matches!(m, Up::Event(e) if matches!(e.event.body, EventBody::SignalBatch(_)))
}

impl OutQueue {
    pub(crate) fn new(cap: usize) -> Self {
        OutQueue {
            items: VecDeque::new(),
            cap,
        }
    }

    /// Returns what was dropped to make room, if anything.
    pub(crate) fn push(&mut self, m: Up) -> Option<Up> {
        if self.items.len() >= self.cap {
            if let Some(i) = self.items.iter().position(droppable) {
                let dropped = self.items.remove(i);
                self.items.push_back(m);
                return dropped;
            }
            if droppable(&m) {
                return Some(m);
            }
        }
        self.items.push_back(m);
        None
    }

    pub(crate) fn pop(&mut self) -> Option<Up> {
        self.items.pop_front()
    }

    /// Puts back a message whose write failed.
    pub(crate) fn unpop(&mut self, m: Up) {
        self.items.push_front(m);
    }

    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
}

#[cfg(test)]
mod tests {
    use nyren_proto::{Contained, LaneCounts, NyrenEvent, SignalBatch};

    use super::*;

    fn batch(n: u64) -> Up {
        Up::event(
            "vm",
            NyrenEvent::new(
                format!("b{n}"),
                "ts",
                "vm",
                EventBody::SignalBatch(SignalBatch {
                    window_ms: n,
                    counts: LaneCounts::default(),
                    score: 0.0,
                }),
            ),
        )
    }

    fn contained(n: u64) -> Up {
        Up::event(
            "vm",
            NyrenEvent::new(
                format!("c{n}"),
                "ts",
                "vm",
                EventBody::Contained(Contained {
                    action: "Process frozen".into(),
                    target: format!("pid {n}"),
                    trace: None,
                    timings: None,
                    thawable: None,
                    actor: None,
                    reason: None,
                    fp_check: None,
                    validated: None,
                }),
            ),
        )
    }

    fn id(m: &Up) -> String {
        match m {
            Up::Event(e) => e.event.event_id.clone(),
            _ => "other".into(),
        }
    }

    #[test]
    fn drops_oldest_batch_never_critical() {
        let mut q = OutQueue::new(3);
        assert!(q.push(batch(1)).is_none());
        assert!(q.push(contained(1)).is_none());
        assert!(q.push(batch(2)).is_none());
        assert_eq!(q.push(contained(2)).map(|m| id(&m)), Some("b1".into()));
        assert_eq!(q.push(batch(3)).map(|m| id(&m)), Some("b2".into()));
        assert_eq!(q.push(contained(3)).map(|m| id(&m)), Some("b3".into()));
        // Only critical events left: a batch is refused, a critical event still goes in.
        assert_eq!(q.push(batch(4)).map(|m| id(&m)), Some("b4".into()));
        assert!(q.push(Up::reply("vm", "cmd", true, "ok")).is_none());
        assert_eq!(q.len(), 4);
        let order: Vec<String> = std::iter::from_fn(|| q.pop()).map(|m| id(&m)).collect();
        assert_eq!(order, ["c1", "c2", "c3", "other"]);
    }
}

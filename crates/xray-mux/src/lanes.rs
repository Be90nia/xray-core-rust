//! 单 carrier 写端之上的控制/数据车道闸门（GH #140）。
//!
//! 一条 carrier 的全部会话共用一个写端。旧实现让所有写入者排在同一把互斥锁的
//! FIFO 队列上：数据洪峰时控制帧（New 探测、元数据 Keep、End）排在一串数据帧
//! 之后，控制面时延随并发会话数线性放大。本模块把「谁下一个写」从互斥锁里拆
//! 出来单独仲裁：控制车道优先，控制连续放行满 [`CONTROL_BURST`] 帧后必须让一帧
//! 数据（控制洪峰不得饿死数据面）。
//!
//! 同会话顺序不归闸门管：每个会话的上行/下行泵写完一帧（等到落盘回执）才产生
//! 下一帧，因此闸门只重排**不同会话之间**的帧，同会话的 New → 数据 → End 不会
//! 越过彼此。

use std::{collections::VecDeque, sync::Arc};

use parking_lot::Mutex;
use tokio::sync::oneshot;

/// 连续放行控制帧的上限：满额后让出一帧数据。
const CONTROL_BURST: u32 = 8;

/// 一帧的调度车道。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// 控制面：New（开帧先于同会话数据）、仅元数据的 Keep、End。
    Control,
    /// 数据面：携带载荷的 Keep。
    Data,
}

/// 车道闸门：同一时刻只放行一个持有者（单写端不变式）。
#[derive(Clone, Default)]
pub(crate) struct LaneGate {
    inner: Arc<GateInner>,
}

#[derive(Default)]
struct GateInner {
    state: Mutex<GateState>,
}

#[derive(Default)]
struct GateState {
    held: bool,
    /// 连续放行的控制帧数（数据帧放行即清零）。
    burst: u32,
    control: VecDeque<oneshot::Sender<GateTicket>>,
    data: VecDeque<oneshot::Sender<GateTicket>>,
}

/// 车道租约。drop 即归还车道，并立即按车道优先级放行下一个等待者。
pub(crate) struct GateTicket(Option<Arc<GateInner>>);

impl LaneGate {
    /// 申请车道；控制车道可越过排队中的数据帧。
    pub(crate) async fn acquire(&self, lane: Lane) -> GateTicket {
        loop {
            let inner = Arc::clone(&self.inner);
            let pending = {
                let mut state = inner.state.lock();
                if !state.held {
                    state.held = true;
                    state.charge(lane);
                    drop(state);
                    return GateTicket(Some(inner));
                }
                let (tx, rx) = oneshot::channel();
                match lane {
                    Lane::Control => state.control.push_back(tx),
                    Lane::Data => state.data.push_back(tx),
                }
                rx
            };
            // 排队期间 future 被丢弃 ⇒ 接收端随它一起 drop，归还路径的 send 失败
            // 即跳过该等待者。Err 只在闸门本体消失时出现（重试一次即可）。
            if let Ok(ticket) = pending.await {
                return ticket;
            }
        }
    }

    /// 排队中的等待者数（测试断言用）。
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        let state = self.inner.state.lock();
        state.control.len() + state.data.len()
    }
}

impl Drop for GateTicket {
    fn drop(&mut self) {
        // None = 已解除武装（等待者取消后从队列取回的空租约），无需归还。
        let Some(inner) = self.0.take() else { return };
        let mut state = inner.state.lock();
        state.held = false;
        while let Some(lane) = state.next_lane() {
            let waiter = match lane {
                Lane::Control => state.control.pop_front(),
                Lane::Data => state.data.pop_front(),
            }
            .expect("next_lane 只会指向非空车道");
            match waiter.send(GateTicket(Some(Arc::clone(&inner)))) {
                Ok(()) => {
                    state.charge(lane);
                    state.held = true;
                    return;
                },
                // 等待者的 future 已取消：租约原样退回，解除武装（不重复归还，
                // 否则会在持锁状态下重入 release），继续放行下一个。
                Err(mut ticket) => ticket.0 = None,
            }
        }
    }
}

impl GateState {
    fn charge(&mut self, lane: Lane) {
        if lane == Lane::Control {
            self.burst = self.burst.saturating_add(1);
        } else {
            self.burst = 0;
        }
    }

    /// 下一个应放行的车道：控制优先，burst 用尽后让一帧数据。
    fn next_lane(&self) -> Option<Lane> {
        if self.control.is_empty() {
            return (!self.data.is_empty()).then_some(Lane::Data);
        }
        if self.data.is_empty() || self.burst < CONTROL_BURST {
            return Some(Lane::Control);
        }
        Some(Lane::Data)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tokio::task::JoinHandle;

    use super::*;

    fn spawn_waiter(gate: LaneGate, lane: Lane, order: Arc<StdMutex<Vec<Lane>>>) -> JoinHandle<()> {
        #[allow(clippy::disallowed_methods, reason = "测试：车道闸门并发放行压测任务")]
        tokio::spawn(async move {
            let ticket = gate.acquire(lane).await;
            order.lock().unwrap().push(lane);
            drop(ticket);
        })
    }

    /// 等闸门排队数到达 `want`（任务调度异步，先让出若干次执行权）。
    async fn wait_queued(gate: &LaneGate, want: usize) {
        for _ in 0..1_000 {
            if gate.queued() == want {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("闸门排队数未到达 {want}（当前 {}）", gate.queued());
    }

    #[tokio::test]
    async fn gate_serializes_holders() {
        let gate = LaneGate::default();
        let first = gate.acquire(Lane::Data).await;
        let second = spawn_waiter(gate.clone(), Lane::Control, Arc::new(StdMutex::new(Vec::new())));
        wait_queued(&gate, 1).await;
        assert!(!second.is_finished(), "第二个持有者不得与第一个并行");
        drop(first);
        second.await.expect("等待者正常结束");
    }

    #[tokio::test]
    async fn control_waiter_overtakes_queued_data() {
        let gate = LaneGate::default();
        let holder = gate.acquire(Lane::Data).await;
        let order = Arc::new(StdMutex::new(Vec::new()));
        let mut data = Vec::new();
        for queued in 1..=3 {
            data.push(spawn_waiter(gate.clone(), Lane::Data, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }
        let control = spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order));
        wait_queued(&gate, 4).await;

        drop(holder);
        for task in data {
            task.await.expect("数据等待者正常结束");
        }
        control.await.expect("控制等待者正常结束");
        assert_eq!(
            *order.lock().unwrap(),
            vec![Lane::Control, Lane::Data, Lane::Data, Lane::Data],
            "控制帧必须越过排队中的数据帧"
        );
    }

    #[tokio::test]
    async fn control_flood_yields_to_data_after_burst() {
        let gate = LaneGate::default();
        let holder = gate.acquire(Lane::Data).await;
        let order = Arc::new(StdMutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for queued in 1..=CONTROL_BURST as usize {
            tasks.push(spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }
        tasks.push(spawn_waiter(gate.clone(), Lane::Data, Arc::clone(&order)));
        wait_queued(&gate, CONTROL_BURST as usize + 1).await;
        // 再来几帧控制：数据帧必须已在它们之间被放行
        for queued in CONTROL_BURST as usize + 2..=CONTROL_BURST as usize + 4 {
            tasks.push(spawn_waiter(gate.clone(), Lane::Control, Arc::clone(&order)));
            wait_queued(&gate, queued).await;
        }

        drop(holder);
        for task in tasks {
            task.await.expect("等待者正常结束");
        }
        let order = order.lock().unwrap().clone();
        assert_eq!(
            order.iter().position(|lane| *lane == Lane::Data),
            Some(CONTROL_BURST as usize),
            "控制连续放行满 burst 后必须让一帧数据，实际顺序 {order:?}"
        );
    }
}

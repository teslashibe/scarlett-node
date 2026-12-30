use anyhow::{Context, Result, bail};
use blake3::Hasher;
use itybity::IntoBits;
use mpz_common::future::Output;
use mpz_core::{Block, lpn::LpnType};
use mpz_memory_core::correlated::Delta;
use mpz_ot_core::{
    chou_orlandi::{self, receiver_state as co_receiver, sender_state as co_sender},
    ferret::{self, FerretConfig},
    kos::{self, receiver_state as kos_receiver, sender_state as kos_sender},
    ot::{OTReceiver, OTSender},
    rcot::{RCOTReceiver, RCOTSender},
};
use zeroize::Zeroize;

use super::wire::{self, decode, encode};

pub type Frame = (u8, Vec<u8>);
pub type DualBlock = ([u8; 16], [u8; 16]);

const DUAL_ROT_DOMAIN: &str = "scarlett-dual-rot/1";

#[derive(Clone, Copy)]
pub struct WireMap {
    pub co_setup: u8,
    pub co_choose: u8,
    pub co_payload: u8,
    pub kos_extend: u8,
    pub kos_chi: u8,
    pub kos_check: u8,
    pub ferret_init: u8,
    pub ferret_recv_extend: u8,
    pub ferret_send_extend: u8,
    pub ferret_recv_check: u8,
    pub ferret_send_check: u8,
}

pub const FORWARD_WIRE: WireMap = WireMap {
    co_setup: wire::CO_SETUP,
    co_choose: wire::CO_CHOOSE,
    co_payload: wire::CO_PAYLOAD,
    kos_extend: wire::KOS_EXTEND,
    kos_chi: wire::KOS_CHI,
    kos_check: wire::KOS_CHECK,
    ferret_init: wire::FERRET_INIT,
    ferret_recv_extend: wire::FERRET_RECV_EXTEND,
    ferret_send_extend: wire::FERRET_SEND_EXTEND,
    ferret_recv_check: wire::FERRET_RECV_CHECK,
    ferret_send_check: wire::FERRET_SEND_CHECK,
};

pub const REVERSE_WIRE: WireMap = WireMap {
    co_setup: wire::REV_CO_SETUP,
    co_choose: wire::REV_CO_CHOOSE,
    co_payload: wire::REV_CO_PAYLOAD,
    kos_extend: wire::REV_KOS_EXTEND,
    kos_chi: wire::REV_KOS_CHI,
    kos_check: wire::REV_KOS_CHECK,
    ferret_init: wire::REV_FERRET_INIT,
    ferret_recv_extend: wire::REV_FERRET_RECV_EXTEND,
    ferret_send_extend: wire::REV_FERRET_SEND_EXTEND,
    ferret_recv_check: wire::REV_FERRET_RECV_CHECK,
    ferret_send_check: wire::REV_FERRET_SEND_CHECK,
};

fn ferret_config() -> FerretConfig {
    let mut builder = FerretConfig::builder();
    builder.lpn_type(LpnType::Regular);
    builder.reserve_bootstrap(false);
    builder.build().expect("valid Ferret Regular config")
}

fn wipe_blocks(blocks: &mut [Block]) {
    for blk in blocks {
        let mut raw = blk.to_bytes();
        raw.zeroize();
        *blk = Block::from(raw);
    }
}

pub fn derive_dual_rot_receiver(rcot_macs: &[Block]) -> Vec<DualBlock> {
    rcot_macs
        .iter()
        .enumerate()
        .map(|(idx, mac)| hash_dual_block(idx, mac))
        .collect()
}

pub fn derive_dual_rot_sender(delta: Delta, rcot_keys: &[Block]) -> Vec<[DualBlock; 2]> {
    let d = *delta.as_block();
    rcot_keys
        .iter()
        .enumerate()
        .map(|(idx, key)| {
            let one = *key ^ d;
            [hash_dual_block(idx, key), hash_dual_block(idx, &one)]
        })
        .collect()
}

fn hash_dual_block(idx: usize, blk: &Block) -> DualBlock {
    let mut hasher = Hasher::new_derive_key(DUAL_ROT_DOMAIN);
    hasher.update(&(idx as u64).to_be_bytes());
    hasher.update(&blk.to_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let mut first = [0u8; 16];
    let mut second = [0u8; 16];
    first.copy_from_slice(&digest[..16]);
    second.copy_from_slice(&digest[16..]);
    (first, second)
}

type FerretRecv = ferret::Receiver<kos::Receiver<kos_receiver::Extension>>;
type FerretSend = ferret::Sender<kos::Sender<kos_sender::Extension>>;

enum ReceiverState {
    BaseOt {
        base: chou_orlandi::Sender<co_sender::Setup>,
        seeds: Box<[[Block; 2]; kos::CSP]>,
    },
    KosExtending(kos::Receiver<kos_receiver::Extension>),
    FerretExtending(Box<FerretRecv>),
    FerretChecking(Box<FerretRecv>),
    Ready(Box<FerretRecv>),
    Failed,
}

pub struct FerretReceiverChannel {
    state: ReceiverState,
    count: usize,
    wires: WireMap,
}

impl Drop for FerretReceiverChannel {
    fn drop(&mut self) {
        if let ReceiverState::BaseOt { seeds, .. } = &mut self.state {
            for pair in seeds.iter_mut() {
                wipe_blocks(pair);
            }
        }
        self.count.zeroize();
    }
}

impl FerretReceiverChannel {
    pub fn start(count: usize, wires: WireMap) -> Result<(Self, Frame)> {
        if count == 0 {
            bail!("Ferret OT count must be non-zero");
        }
        let (setup, base) = chou_orlandi::Sender::new().setup();
        let seeds: [[Block; 2]; kos::CSP] = std::array::from_fn(|_| [Block::random(&mut rand::rng()), Block::random(&mut rand::rng())]);
        Ok((
            Self {
                state: ReceiverState::BaseOt { base, seeds: Box::new(seeds) },
                count,
                wires,
            },
            (wires.co_setup, encode(&setup)?),
        ))
    }

    pub fn on_choose(&mut self, payload: &[u8]) -> Result<Vec<Frame>> {
        let ReceiverState::BaseOt { mut base, mut seeds } = std::mem::replace(&mut self.state, ReceiverState::Failed) else {
            bail!("unexpected base-OT choice");
        };
        drop(base.queue_send_ot(&seeds[..]).map_err(|e| anyhow::anyhow!("base OT: {e}"))?);
        let co_payload = base.send(decode(payload)?).map_err(|e| anyhow::anyhow!("base OT: {e}"))?;
        let mut frames = vec![(self.wires.co_payload, encode(&co_payload)?)];
        let cfg = ferret_config();
        let mut kos_recv = kos::Receiver::new(kos::ReceiverConfig::default()).setup(*seeds);
        for pair in seeds.iter_mut() {
            wipe_blocks(pair);
        }
        let temp_ferret = ferret::Receiver::new(Block::ZERO, cfg, kos::Receiver::new(kos::ReceiverConfig::default()).setup([[Block::ZERO; 2]; kos::CSP]));
        temp_ferret.alloc_bootstrap().map_err(|e| anyhow::anyhow!("Ferret bootstrap calculation: {e}"))?;
        let bootstrap_needed = mpz_ot_core::ferret::REGULAR_PARAMS[0].t
            * ((mpz_ot_core::ferret::REGULAR_PARAMS[0].n / mpz_ot_core::ferret::REGULAR_PARAMS[0].t).ilog2() as usize)
            + mpz_ot_core::ferret::REGULAR_PARAMS[0].k
            + 128;
        drop(temp_ferret);
        kos_recv.alloc(bootstrap_needed).map_err(|e| anyhow::anyhow!("KOS bootstrap alloc: {e}"))?;
        while kos_recv.wants_extend() {
            let ext = kos_recv.extend().map_err(|e| anyhow::anyhow!("KOS bootstrap extend: {e}"))?;
            frames.push((self.wires.kos_extend, encode(&ext)?));
        }
        self.state = ReceiverState::KosExtending(kos_recv);
        Ok(frames)
    }

    pub fn on_kos_chi(&mut self, payload: &[u8]) -> Result<Vec<Frame>> {
        let ReceiverState::KosExtending(mut kos_recv) = std::mem::replace(&mut self.state, ReceiverState::Failed) else {
            bail!("unexpected KOS challenge");
        };
        let check = kos_recv.check(decode(payload)?).map_err(|e| anyhow::anyhow!("KOS check: {e}"))?;
        let mut seed = Block::random(&mut rand::rng());
        let mut ferret_recv = Box::new(ferret::Receiver::new(seed, ferret_config(), kos_recv));
        wipe_blocks(std::slice::from_mut(&mut seed));
        let init = ferret_recv.initialize().map_err(|e| anyhow::anyhow!("Ferret init: {e}"))?;
        ferret_recv.alloc(self.count).map_err(|e| anyhow::anyhow!("Ferret alloc: {e}"))?;
        let recv_ext = ferret_recv.start_extend().map_err(|e| anyhow::anyhow!("Ferret start_extend: {e}"))?;
        let frames = vec![
            (self.wires.kos_check, encode(&check)?),
            (self.wires.ferret_init, encode(&init)?),
            (self.wires.ferret_recv_extend, encode(&recv_ext)?),
        ];
        self.state = ReceiverState::FerretExtending(ferret_recv);
        Ok(frames)
    }

    pub fn on_ferret_send_extend(&mut self, payload: &[u8]) -> Result<Frame> {
        let ReceiverState::FerretExtending(mut ferret_recv) = std::mem::replace(&mut self.state, ReceiverState::Failed) else {
            bail!("unexpected Ferret sender extend");
        };
        let recv_check = ferret_recv.extend(decode(payload)?).map_err(|e| anyhow::anyhow!("Ferret receiver extend: {e}"))?;
        self.state = ReceiverState::FerretChecking(ferret_recv);
        Ok((self.wires.ferret_recv_check, encode(&recv_check)?))
    }

    pub fn on_ferret_send_check(&mut self, payload: &[u8]) -> Result<Option<Frame>> {
        let ReceiverState::FerretChecking(mut ferret_recv) = std::mem::replace(&mut self.state, ReceiverState::Failed) else {
            bail!("unexpected Ferret sender check");
        };
        ferret_recv.finish_extend(decode(payload)?).map_err(|e| anyhow::anyhow!("Ferret finish_extend: {e}"))?;
        if ferret_recv.wants_extend() {
            let next_ext = ferret_recv.start_extend().map_err(|e| anyhow::anyhow!("Ferret next start_extend: {e}"))?;
            self.state = ReceiverState::FerretExtending(ferret_recv);
            Ok(Some((self.wires.ferret_recv_extend, encode(&next_ext)?)))
        } else {
            self.state = ReceiverState::Ready(ferret_recv);
            Ok(None)
        }
    }

    pub fn ready(&self) -> bool {
        matches!(self.state, ReceiverState::Ready(_))
    }

    pub fn take_rcot(&mut self, n: usize) -> Result<(Vec<bool>, Vec<Block>)> {
        let ReceiverState::Ready(ferret_recv) = &mut self.state else {
            bail!("Ferret receiver is not ready");
        };
        let out = ferret_recv.try_recv_rcot(n).map_err(|e| anyhow::anyhow!("Ferret try_recv_rcot: {e}"))?;
        Ok((out.choices, out.msgs))
    }
}

#[allow(clippy::large_enum_variant)]
enum SenderState {
    Start(chou_orlandi::Receiver),
    BaseOt {
        base: chou_orlandi::Receiver<co_receiver::Setup>,
        seeds: <chou_orlandi::Receiver<co_receiver::Setup> as OTReceiver<bool, Block>>::Future,
    },
    KosExtending(kos::Sender<kos_sender::Extension>),
    KosChecking(kos::Sender<kos_sender::Extension>),
    FerretWaitInit(Box<FerretSend>),
    FerretWaitExtend(Box<FerretSend>),
    FerretWaitCheck(Box<FerretSend>),
    Ready(Box<FerretSend>),
    Failed,
}

pub struct FerretSenderChannel {
    state: SenderState,
    delta: Delta,
    count: usize,
    wires: WireMap,
}

impl Drop for FerretSenderChannel {
    fn drop(&mut self) {
        let mut raw = self.delta.into_inner().to_bytes();
        raw.zeroize();
        self.delta = Delta::new(Block::from(raw));
        self.count.zeroize();
    }
}

impl FerretSenderChannel {
    pub fn new(count: usize, wires: WireMap) -> Self {
        let delta = Delta::random(&mut rand::rng());
        Self {
            state: SenderState::Start(chou_orlandi::Receiver::new()),
            delta,
            count,
            wires,
        }
    }

    pub fn delta(&self) -> Delta {
        self.delta
    }

    pub fn on_setup(&mut self, payload: &[u8]) -> Result<Frame> {
        if self.count == 0 {
            bail!("Ferret OT count must be non-zero");
        }
        let SenderState::Start(base) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected base-OT setup");
        };
        let mut base = base.setup(decode(payload)?);
        let mut choices = self.delta.into_inner().into_lsb0_vec();
        let seeds = base.queue_recv_ot(&choices).map_err(|e| anyhow::anyhow!("base OT: {e}"))?;
        choices.zeroize();
        let choose = base.choose();
        self.state = SenderState::BaseOt { base, seeds };
        Ok((self.wires.co_choose, encode(&choose)?))
    }

    pub fn on_payload(&mut self, payload: &[u8]) -> Result<()> {
        let SenderState::BaseOt { mut base, mut seeds } = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected base-OT payload");
        };
        base.receive(decode(payload)?).map_err(|e| anyhow::anyhow!("base OT: {e}"))?;
        let msgs = seeds.try_recv().ok().flatten().context("base OT did not complete")?.msgs;
        let mut seed_arr: [Block; kos::CSP] = msgs.try_into().ok().context("base OT returned wrong seed count")?;
        let bootstrap_needed = mpz_ot_core::ferret::REGULAR_PARAMS[0].t
            * ((mpz_ot_core::ferret::REGULAR_PARAMS[0].n / mpz_ot_core::ferret::REGULAR_PARAMS[0].t).ilog2() as usize)
            + mpz_ot_core::ferret::REGULAR_PARAMS[0].k
            + 128;
        let mut kos_send = kos::Sender::new(kos::SenderConfig::default(), self.delta.into_inner()).setup(seed_arr);
        wipe_blocks(&mut seed_arr);
        kos_send.alloc(bootstrap_needed).map_err(|e| anyhow::anyhow!("KOS sender alloc: {e}"))?;
        self.state = SenderState::KosExtending(kos_send);
        Ok(())
    }

    pub fn on_kos_extend(&mut self, payload: &[u8]) -> Result<Option<Frame>> {
        let SenderState::KosExtending(mut kos_send) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected KOS extend");
        };
        kos_send.extend(decode(payload)?).map_err(|e| anyhow::anyhow!("KOS extend: {e}"))?;
        if kos_send.wants_extend() {
            self.state = SenderState::KosExtending(kos_send);
            return Ok(None);
        }
        let chi = kos_send.check_start();
        self.state = SenderState::KosChecking(kos_send);
        Ok(Some((self.wires.kos_chi, encode(&chi)?)))
    }

    pub fn on_kos_check(&mut self, payload: &[u8]) -> Result<()> {
        let SenderState::KosChecking(mut kos_send) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected KOS check");
        };
        kos_send.check(decode(payload)?).map_err(|e| anyhow::anyhow!("KOS consistency check failed: {e}"))?;
        let mut seed = Block::random(&mut rand::rng());
        let ferret_send = Box::new(ferret::Sender::new(seed, ferret_config(), kos_send));
        wipe_blocks(std::slice::from_mut(&mut seed));
        self.state = SenderState::FerretWaitInit(ferret_send);
        Ok(())
    }

    pub fn on_ferret_init(&mut self, payload: &[u8]) -> Result<()> {
        let SenderState::FerretWaitInit(mut ferret_send) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected Ferret init");
        };
        ferret_send.initialize(decode(payload)?).map_err(|e| anyhow::anyhow!("Ferret sender init: {e}"))?;
        ferret_send.alloc(self.count).map_err(|e| anyhow::anyhow!("Ferret sender alloc: {e}"))?;
        self.state = SenderState::FerretWaitExtend(ferret_send);
        Ok(())
    }

    pub fn on_ferret_recv_extend(&mut self, payload: &[u8]) -> Result<Frame> {
        let SenderState::FerretWaitExtend(mut ferret_send) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected Ferret receiver extend");
        };
        ferret_send.start_extend().map_err(|e| anyhow::anyhow!("Ferret sender start_extend: {e}"))?;
        let send_ext = ferret_send.extend(decode(payload)?).map_err(|e| anyhow::anyhow!("Ferret sender extend: {e}"))?;
        self.state = SenderState::FerretWaitCheck(ferret_send);
        Ok((self.wires.ferret_send_extend, encode(&send_ext)?))
    }

    pub fn on_ferret_recv_check(&mut self, payload: &[u8]) -> Result<Frame> {
        let SenderState::FerretWaitCheck(mut ferret_send) = std::mem::replace(&mut self.state, SenderState::Failed) else {
            bail!("unexpected Ferret receiver check");
        };
        let send_check = ferret_send.check(decode(payload)?).map_err(|e| anyhow::anyhow!("Ferret sender check: {e}"))?;
        ferret_send.finish_extend().map_err(|e| anyhow::anyhow!("Ferret sender finish_extend: {e}"))?;
        let frame = (self.wires.ferret_send_check, encode(&send_check)?);
        if ferret_send.wants_extend() {
            self.state = SenderState::FerretWaitExtend(ferret_send);
        } else {
            self.state = SenderState::Ready(ferret_send);
        }
        Ok(frame)
    }

    pub fn ready(&self) -> bool {
        matches!(self.state, SenderState::Ready(_))
    }

    pub fn take_rcot(&mut self, n: usize) -> Result<Vec<Block>> {
        let SenderState::Ready(ferret_send) = &mut self.state else {
            bail!("Ferret sender is not ready");
        };
        let out = ferret_send.try_send_rcot(n).map_err(|e| anyhow::anyhow!("Ferret try_send_rcot: {e}"))?;
        Ok(out.keys)
    }
}

#[cfg(test)]
pub(crate) fn drive_pair(count: usize, wires: WireMap) -> (FerretReceiverChannel, FerretSenderChannel) {
    let (mut recv, setup) = FerretReceiverChannel::start(count, wires).unwrap();
    let mut send = FerretSenderChannel::new(count, wires);
    let choose = send.on_setup(&setup.1).unwrap();
    let mut chi = None;
    for (kind, payload) in recv.on_choose(&choose.1).unwrap() {
        if kind == wires.co_payload {
            send.on_payload(&payload).unwrap();
        } else if kind == wires.kos_extend {
            chi = send.on_kos_extend(&payload).unwrap().or(chi);
        }
    }
    let mut next_recv_extend = None;
    for (kind, payload) in recv.on_kos_chi(&chi.unwrap().1).unwrap() {
        if kind == wires.kos_check {
            send.on_kos_check(&payload).unwrap();
        } else if kind == wires.ferret_init {
            send.on_ferret_init(&payload).unwrap();
        } else if kind == wires.ferret_recv_extend {
            next_recv_extend = Some(payload);
        }
    }
    while let Some(ext_payload) = next_recv_extend.take() {
        let send_ext = send.on_ferret_recv_extend(&ext_payload).unwrap();
        let recv_chk = recv.on_ferret_send_extend(&send_ext.1).unwrap();
        let send_chk = send.on_ferret_recv_check(&recv_chk.1).unwrap();
        if let Some((_, more)) = recv.on_ferret_send_check(&send_chk.1).unwrap() {
            next_recv_extend = Some(more);
        }
    }
    assert!(recv.ready() && send.ready());
    (recv, send)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ferret_rcot_and_dual_rot_correlations_hold_across_single_and_multi_pass() {
        for count in [3_000usize, 300_000usize] {
            let (mut recv, mut send) = drive_pair(count, FORWARD_WIRE);
            let delta = send.delta();
            assert!(delta.as_block().lsb());
            let (choices, macs) = recv.take_rcot(count).unwrap();
            let keys = send.take_rcot(count).unwrap();
            assert!(choices.iter().take(256).any(|&c| c) && choices.iter().take(256).any(|&c| !c));
            for i in [0, 1, 17, count / 2, count - 1] {
                let expected = if choices[i] { keys[i] ^ *delta.as_block() } else { keys[i] };
                assert_eq!(macs[i], expected);
            }
            let r_dual = derive_dual_rot_receiver(&macs[..64]);
            let s_dual = derive_dual_rot_sender(delta, &keys[..64]);
            for i in 0..64 {
                assert_eq!(r_dual[i], s_dual[i][choices[i] as usize]);
                assert_ne!(s_dual[i][0], s_dual[i][1]);
            }
        }
    }

    #[test]
    fn tampered_ferret_spcots_fail_consistency_check() {
        let wires = FORWARD_WIRE;
        let (mut recv, setup) = FerretReceiverChannel::start(2048, wires).unwrap();
        let mut send = FerretSenderChannel::new(2048, wires);
        let choose = send.on_setup(&setup.1).unwrap();
        let mut chi = None;
        for (kind, payload) in recv.on_choose(&choose.1).unwrap() {
            if kind == wires.co_payload {
                send.on_payload(&payload).unwrap();
            } else {
                chi = send.on_kos_extend(&payload).unwrap().or(chi);
            }
        }
        let mut ext_payload = None;
        for (kind, payload) in recv.on_kos_chi(&chi.unwrap().1).unwrap() {
            if kind == wires.kos_check {
                send.on_kos_check(&payload).unwrap();
            } else if kind == wires.ferret_init {
                send.on_ferret_init(&payload).unwrap();
            } else {
                ext_payload = Some(payload);
            }
        }
        let mut send_ext = send.on_ferret_recv_extend(&ext_payload.unwrap()).unwrap();
        let idx = send_ext.1.len() / 2;
        send_ext.1[idx] ^= 0xff;
        let recv_chk = recv.on_ferret_send_extend(&send_ext.1).unwrap();
        let send_chk = send.on_ferret_recv_check(&recv_chk.1).unwrap();
        assert!(recv.on_ferret_send_check(&send_chk.1).is_err());
        assert!(!recv.ready());
    }
}

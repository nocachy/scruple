use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rand::rngs::OsRng;
use rand::RngCore;
use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use thiserror::Error;

use crate::crypto::{blake3_domain, Hash32};
use crate::idle::IdleGate;
use crate::params::{NetworkParams, LWMA_WINDOW, RANDOMX_EPOCH_LAG, RANDOMX_EPOCH_LENGTH};
use crate::types::BlockHeader;

#[derive(Debug, Error)]
pub enum PowError {
    #[error("RandomX error: {0}")]
    RandomX(String),
    #[error("invalid compact target bits: 0x{0:08x}")]
    InvalidTargetBits(u32),
}

/// Minimal 256-bit unsigned integer (little-endian limbs) for deterministic target & work math.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256(pub [u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let offset = (3 - i) * 8;
            *limb = u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let offset = (3 - i) * 8;
            out[offset..offset + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn saturating_mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let prod = self.0[i] as u128 * rhs as u128 + carry;
            *slot = prod as u64;
            carry = prod >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn div_u64(self, rhs: u64) -> Self {
        assert!(rhs != 0);
        let mut out = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | (self.0[i] as u128);
            out[i] = (cur / rhs as u128) as u64;
            rem = cur % rhs as u128;
        }
        Self(out)
    }

    /// Exact `(self * mul) / div` using a 320-bit intermediate product so large work values
    /// never spuriously saturate before dividing. Saturates to `U256::MAX` only if the
    /// final quotient exceeds `U256::MAX`.
    pub fn mul_div_u64(self, mul: u64, div: u64) -> Self {
        assert!(div != 0);
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for (i, slot) in prod.iter_mut().enumerate().take(4) {
            let p = (self.0[i] as u128) * (mul as u128) + carry;
            *slot = p as u64;
            carry = p >> 64;
        }
        prod[4] = carry as u64;

        let mut out = [0u64; 5];
        let mut rem = 0u128;
        for i in (0..5).rev() {
            let cur = (rem << 64) | (prod[i] as u128);
            out[i] = (cur / div as u128) as u64;
            rem = cur % div as u128;
        }
        if out[4] > 0 {
            Self::MAX
        } else {
            Self([out[0], out[1], out[2], out[3]])
        }
    }

    pub fn shl1(self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        Self(out)
    }

    pub fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        self.0[idx / 64] |= 1u64 << (idx % 64);
    }

    pub fn sub_checked(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for (i, slot) in out.iter_mut().enumerate() {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                *slot = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                *slot = diff as u64;
                borrow = 0;
            }
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn saturating_sub(self, rhs: Self) -> Self {
        self.sub_checked(rhs).unwrap_or(Self::ZERO)
    }

    /// Exact unsigned 256-bit integer division (`self / rhs`).
    pub fn div_u256(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero());
        if self < rhs {
            return Self::ZERO;
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256).rev() {
            r = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.sub_checked(rhs).unwrap();
                q.set_bit(i);
            }
        }
        q
    }
}

/// Decode compact `target_bits` (Bitcoin nBits style) into a non-zero 256-bit target.
pub fn bits_to_target(bits: u32) -> Result<U256, PowError> {
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x00ff_ffff;
    if exp == 0 || exp > 32 || mant == 0 || (mant & 0x0080_0000) != 0 {
        return Err(PowError::InvalidTargetBits(bits));
    }
    let mut bytes = [0u8; 32];
    let mant_bytes = [(mant >> 16) as u8, (mant >> 8) as u8, mant as u8];
    // Place the 3-byte mantissa so its MSB sits at byte index (32 - exp).
    let start = 32usize.saturating_sub(exp);
    for (i, &b) in mant_bytes.iter().enumerate() {
        let idx = start + i;
        if idx < 32 {
            bytes[idx] = b;
        }
    }
    let target = U256::from_be_bytes(&bytes);
    if target.is_zero() {
        return Err(PowError::InvalidTargetBits(bits));
    }
    Ok(target)
}

/// Encode a 256-bit target back into canonical compact `target_bits`.
pub fn target_to_bits(target: U256) -> u32 {
    let bytes = target.to_be_bytes();
    let first_nonzero = match bytes.iter().position(|&b| b != 0) {
        Some(pos) => pos,
        None => return 0x0101_0000, // Encodes U256::ONE (smallest valid non-zero target).
    };
    let mut exp = 32 - first_nonzero;
    let mut mant: u32 = 0;
    for i in 0..3 {
        mant <<= 8;
        if first_nonzero + i < 32 {
            mant |= bytes[first_nonzero + i] as u32;
        }
    }
    // Keep bit 23 clear (positive mantissa convention).
    if (mant & 0x0080_0000) != 0 {
        mant >>= 8;
        exp += 1;
    }
    if exp > 32 {
        return 0x207f_ffff;
    }
    ((exp as u32) << 24) | (mant & 0x007f_ffff)
}

/// Estimated expected hashes (work) for a block with `target_bits`: `floor(2^256 / (target + 1))`.
pub fn work_from_bits(bits: u32) -> Result<U256, PowError> {
    let target = bits_to_target(bits)?;
    if target == U256::MAX {
        return Ok(U256::ONE);
    }
    let denom = target.saturating_add(U256::ONE);
    // (2^256 - 1 - target) / (target + 1) + 1  == floor(2^256 / (target + 1))
    let num = U256::MAX.sub_checked(target).unwrap();
    Ok(num.div_u256(denom).saturating_add(U256::ONE))
}

/// Check whether a 32-byte RandomX hash meets `target_bits`.
pub fn hash_meets_target(hash: &Hash32, target_bits: u32) -> Result<bool, PowError> {
    let target = bits_to_target(target_bits)?;
    let val = U256::from_be_bytes(hash);
    Ok(val <= target)
}

/// Convert an integer "1-in-N" pool share difficulty into a 256-bit PoW target (`floor(U256::MAX / difficulty)`).
pub fn difficulty_to_target(difficulty: u64) -> U256 {
    if difficulty <= 1 {
        U256::MAX
    } else {
        U256::MAX.div_u64(difficulty)
    }
}

/// Return the effective share target for pool mining: never harder than the network block target,
/// so a valid mainnet/testnet/devnet block hash is always accepted as a share.
pub fn effective_share_target(
    share_difficulty: u64,
    network_target_bits: u32,
) -> Result<U256, PowError> {
    let net_target = bits_to_target(network_target_bits)?;
    Ok(difficulty_to_target(share_difficulty.max(1)).max(net_target))
}

/// Approximate 1-in-N difficulty achieved by `hash` (first 64 big-endian bits of hash digest).
pub fn hash_difficulty_approx(hash: &Hash32) -> u64 {
    let hi = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    if hi == 0 {
        u64::MAX
    } else {
        (((1u128 << 64) / (hi as u128)).min(u64::MAX as u128)) as u64
    }
}

/// A nonce/hash hit discovered while mining a disjoint pool nonce range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolShareHit {
    pub nonce: u64,
    pub hash: Hash32,
}

/// Compute the RandomX seed key height for a given block height.
/// Rotates every `RANDOMX_EPOCH_LENGTH` blocks with a `RANDOMX_EPOCH_LAG`-block delay.
pub fn randomx_seed_height(height: u64) -> Option<u64> {
    if height < RANDOMX_EPOCH_LENGTH + RANDOMX_EPOCH_LAG {
        None
    } else {
        Some(((height - RANDOMX_EPOCH_LAG) / RANDOMX_EPOCH_LENGTH) * RANDOMX_EPOCH_LENGTH)
    }
}

/// Epoch-0 RandomX seed key, derived from the network genesis seed and genesis timestamp.
pub fn genesis_randomx_seed(params: &NetworkParams) -> Hash32 {
    let mut data = Vec::with_capacity(params.genesis_seed.len() + 8);
    data.extend_from_slice(params.genesis_seed);
    data.extend_from_slice(&params.genesis_timestamp.to_le_bytes());
    blake3_domain(b"scruple-rx-genesis", &data)
}

/// Per-block LWMA (Linearly Weighted Moving Average) difficulty adjustment.
/// `recent_headers` must be ordered oldest -> newest and contain the tip and up to `LWMA_WINDOW`
/// preceding headers (i.e. up to `LWMA_WINDOW + 1` headers).
pub fn next_target_bits(params: &NetworkParams, recent_headers: &[BlockHeader]) -> u32 {
    if recent_headers.len() < 2 {
        return params.initial_target_bits;
    }
    let max_target = bits_to_target(params.max_target_bits).expect("valid max_target_bits");
    let t = params.target_block_time_secs.max(1);
    let max_dt = t.saturating_mul(6).max(1);

    let slice = if recent_headers.len() > LWMA_WINDOW + 1 {
        &recent_headers[recent_headers.len() - (LWMA_WINDOW + 1)..]
    } else {
        recent_headers
    };
    let n = (slice.len() - 1) as u64;

    let mut weighted_solvetimes: u64 = 0;
    let mut sum_work = U256::ZERO;
    // Zawy LWMA-1 monotonic `previous_ts` rule: prevents miners from collapsing difficulty
    // by alternating max-future timestamps (`now + 600`) with backdated `MTP + 1` timestamps.
    let mut previous_ts = slice[0].timestamp;
    for (k, hdr) in slice.iter().enumerate().skip(1) {
        let this_ts = hdr.timestamp.max(previous_ts.saturating_add(1));
        let dt = (this_ts - previous_ts).clamp(1, max_dt);
        previous_ts = this_ts;
        weighted_solvetimes = weighted_solvetimes.saturating_add((k as u64).saturating_mul(dt));
        let w = work_from_bits(hdr.target_bits).unwrap_or(U256::ONE);
        sum_work = sum_work.saturating_add(w);
    }

    let expected_weighted = t.saturating_mul(n).saturating_mul(n + 1) / 2;
    let avg_work = sum_work.div_u64(n);
    // Exact 320-bit intermediate: next_work = avg_work * expected_weighted / weighted_solvetimes
    let next_work = avg_work.mul_div_u64(expected_weighted.max(1), weighted_solvetimes.max(1));

    let raw_target = if next_work.is_zero() {
        max_target
    } else {
        U256::MAX.div_u256(next_work).max(U256::ONE)
    };

    // Smooth single-block clamp: at most 2x harder or 2x easier than tip, never above max_target.
    let tip_target = bits_to_target(slice.last().unwrap().target_bits)
        .unwrap_or(max_target)
        .min(max_target);
    let min_step = tip_target.div_u64(2).max(U256::ONE).min(max_target);
    let max_step = tip_target
        .saturating_mul_u64(2)
        .min(max_target)
        .max(min_step);
    let clamped = raw_target.clamp(min_step, max_step).min(max_target);

    target_to_bits(clamped)
}

/// RandomX memory / performance mode for solo CPU mining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomXMode {
    /// Light mode (~256 MB RAM): fast seed initialization, ideal for validating nodes & low-RAM hosts.
    Light,
    /// Full-memory mode (~2 GB shared dataset): slower per-epoch init, 5-10x faster CPU mining.
    FullMemory,
}

/// Wrapper allowing read-only sharing of an initialized `RandomXCache` across mining worker threads.
///
/// SAFETY: Per `randomx.h`, once `randomx_init_cache` returns, the cache is strictly read-only
/// and safe to share concurrently across multiple independent `randomx_vm` instances on separate threads.
#[derive(Clone)]
struct SharedCache(RandomXCache);
unsafe impl Send for SharedCache {}
unsafe impl Sync for SharedCache {}

/// Wrapper allowing read-only sharing of an initialized 2 GB `RandomXDataset` across mining worker threads.
///
/// SAFETY: Per `randomx.h`, once `randomx_init_dataset` finishes initializing all dataset items,
/// the dataset buffer is strictly read-only and safe to share concurrently across multiple
/// independent `randomx_vm` instances on separate threads.
#[derive(Clone)]
struct SharedDataset(RandomXDataset);
unsafe impl Send for SharedDataset {}
unsafe impl Sync for SharedDataset {}

/// Reusable RandomX light-mode engine (~256 MB RAM per cached seed) with automatic 2-epoch LRU
/// key caching so fork validation across a RandomX epoch boundary never thrashes cache init.
/// Used by validating full nodes and light single-threaded callers.
pub struct RandomXEngine {
    flags: RandomXFlag,
    /// Up to 2 most-recently-used `(seed, vm)` pairs (index 0 = most recently used).
    vms: Vec<(Hash32, RandomXVM)>,
}

/// SAFETY: `RandomXEngine` exclusively owns its `RandomXVM` instances and underlying `RandomXCache`s,
/// and all hashing methods require `&mut self`. RandomX holds no thread-local state, so
/// transferring ownership across threads (e.g. inside a `Mutex<RandomXEngine>`) is sound.
unsafe impl Send for RandomXEngine {}

const MAX_CACHED_RANDOMX_VMS: usize = 2;

fn recommended_flags() -> RandomXFlag {
    let flags = RandomXFlag::get_recommended_flags();
    #[cfg(target_os = "android")]
    let flags = {
        let mut f = flags & !RandomXFlag::FLAG_LARGE_PAGES;
        // Try secure W^X JIT only if mprotect(PROT_READ | PROT_EXEC) succeeds and CPU isn't BTI-enforced;
        // otherwise strip FLAG_JIT while keeping FLAG_HARD_AES intact.
        if android_jit_supported() {
            f |= RandomXFlag::FLAG_SECURE;
        } else {
            f &= !RandomXFlag::FLAG_JIT;
        }
        f
    };
    flags
}

#[cfg(target_os = "android")]
fn android_jit_supported() -> bool {
    // 1. Check if hardware BTI (Branch Target Identification) is active in AT_HWCAP2 (bit 17 on AArch64).
    // RandomX 1.6.0's assembly lacks BTI landing pads and will SIGSEGV on BTI-enforced devices.
    const AT_HWCAP2: libc::c_ulong = 26;
    const HWCAP2_BTI: libc::c_ulong = 1 << 17;
    let hwcap2 = unsafe { libc::getauxval(AT_HWCAP2) };
    if (hwcap2 & HWCAP2_BTI) != 0 {
        return false;
    }

    // 2. Probe whether SELinux allows transitioning anonymous RW memory to RX (W^X).
    unsafe {
        let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        if page_size == 0 {
            return false;
        }
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            page_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if ptr == libc::MAP_FAILED {
            return false;
        }
        let ok = libc::mprotect(ptr, page_size, libc::PROT_READ | libc::PROT_EXEC) == 0;
        libc::munmap(ptr, page_size);
        ok
    }
}

impl RandomXEngine {
    pub fn new() -> Self {
        // Light mode with recommended CPU optimizations (JIT / AES / Argon2 SIMD where available).
        let flags = recommended_flags();
        Self {
            flags,
            vms: Vec::with_capacity(MAX_CACHED_RANDOMX_VMS),
        }
    }

    fn ensure_seed(&mut self, seed: Hash32) -> Result<&RandomXVM, PowError> {
        if let Some(pos) = self.vms.iter().position(|(s, _)| *s == seed) {
            if pos > 0 {
                let entry = self.vms.remove(pos);
                self.vms.insert(0, entry);
            }
            return Ok(&self.vms[0].1);
        }

        let cache =
            RandomXCache::new(self.flags, &seed).map_err(|e| PowError::RandomX(e.to_string()))?;

        if self.vms.len() < MAX_CACHED_RANDOMX_VMS {
            let vm = RandomXVM::new(self.flags, Some(cache), None)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            self.vms.insert(0, (seed, vm));
        } else {
            // Reinitialize the least-recently-used VM slot in place and promote to MRU.
            let mut lru = self.vms.pop().unwrap();
            lru.1
                .reinit_cache(cache)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            lru.0 = seed;
            self.vms.insert(0, lru);
        }
        Ok(&self.vms[0].1)
    }

    /// Compute the 32-byte RandomX PoW hash of a serialized 85-byte block header.
    pub fn hash_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<Hash32, PowError> {
        let vm = self.ensure_seed(seed)?;
        hash_header_with_vm(vm, header)
    }

    /// Verify that a block header satisfies its declared `target_bits` under RandomX.
    pub fn verify_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<bool, PowError> {
        let hash = self.hash_header(seed, header)?;
        hash_meets_target(&hash, header.target_bits)
    }
}

fn hash_header_with_vm(vm: &RandomXVM, header: &BlockHeader) -> Result<Hash32, PowError> {
    let bytes = header.to_bytes();
    let out = vm
        .calculate_hash(&bytes)
        .map_err(|e| PowError::RandomX(e.to_string()))?;
    out.try_into()
        .map_err(|_| PowError::RandomX("unexpected hash length".into()))
}

/// Thread safe RandomX light mode verifier: `Send + Sync`, shared by reference across threads.
///
/// One light cache (about 256 MiB) is kept per seed, at most two seeds, least recently used
/// evicted. Every `hash_header` call builds its own short lived `RandomXVM` on the shared cache
/// and drops it when done, so threads never share a VM.
///
/// The first call for a new seed builds its cache while holding the internal lock, which blocks
/// every other caller until it is done. Only pass seeds derived from validated chain state
/// (`ChainState::randomx_seed_for` of a known header), never a seed taken from untrusted input.
pub struct SharedVerifier {
    flags: RandomXFlag,
    caches: Mutex<Vec<(Hash32, SharedCache)>>,
    cache_builds: AtomicU64,
}

impl SharedVerifier {
    pub fn new() -> Self {
        Self {
            flags: recommended_flags(),
            caches: Mutex::new(Vec::with_capacity(MAX_CACHED_RANDOMX_VMS)),
            cache_builds: AtomicU64::new(0),
        }
    }

    pub fn cache_builds(&self) -> u64 {
        self.cache_builds.load(Ordering::Relaxed)
    }

    fn cache_for(&self, seed: Hash32) -> Result<SharedCache, PowError> {
        let mut caches = self.caches.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = caches.iter().position(|(s, _)| *s == seed) {
            if pos > 0 {
                let entry = caches.remove(pos);
                caches.insert(0, entry);
            }
            return Ok(caches[0].1.clone());
        }
        let cache = RealRxBackend.alloc_cache(self.flags, &seed)?;
        self.cache_builds.fetch_add(1, Ordering::Relaxed);
        if caches.len() >= MAX_CACHED_RANDOMX_VMS {
            caches.pop();
        }
        caches.insert(0, (seed, cache.clone()));
        Ok(cache)
    }

    /// RandomX hash of `header` under `seed`, identical to `RandomXEngine::hash_header`.
    pub fn hash_header(&self, seed: Hash32, header: &BlockHeader) -> Result<Hash32, PowError> {
        let cache = self.cache_for(seed)?;
        let vm = RandomXVM::new(self.flags, Some(cache.0), None)
            .map_err(|e| PowError::RandomX(e.to_string()))?;
        hash_header_with_vm(&vm, header)
    }

    pub fn verify_header(&self, seed: Hash32, header: &BlockHeader) -> Result<bool, PowError> {
        let hash = self.hash_header(seed, header)?;
        hash_meets_target(&hash, header.target_bits)
    }
}

impl Default for SharedVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for RandomXEngine {
    fn default() -> Self {
        Self::new()
    }
}

trait RxAllocBackend {
    type Cache: Clone;
    type Dataset: Clone;

    fn alloc_cache(&self, flags: RandomXFlag, seed: &Hash32) -> Result<Self::Cache, PowError>;
    fn alloc_dataset(
        &self,
        flags: RandomXFlag,
        cache: &Self::Cache,
    ) -> Result<Self::Dataset, PowError>;
}

struct RealRxBackend;

impl RxAllocBackend for RealRxBackend {
    type Cache = SharedCache;
    type Dataset = SharedDataset;

    fn alloc_cache(&self, flags: RandomXFlag, seed: &Hash32) -> Result<Self::Cache, PowError> {
        let cache = RandomXCache::new(flags, seed).map_err(|e| PowError::RandomX(e.to_string()))?;
        Ok(SharedCache(cache))
    }

    fn alloc_dataset(
        &self,
        flags: RandomXFlag,
        cache: &Self::Cache,
    ) -> Result<Self::Dataset, PowError> {
        let dataset = RandomXDataset::new(flags, cache.0.clone(), 0)
            .map_err(|e| PowError::RandomX(e.to_string()))?;
        Ok(SharedDataset(dataset))
    }
}

struct MinerAllocState<B: RxAllocBackend> {
    current_seed: Option<Hash32>,
    cache: Option<B::Cache>,
    dataset: Option<B::Dataset>,
    cache_large_pages: bool,
    dataset_large_pages: bool,
}

impl<B: RxAllocBackend> Default for MinerAllocState<B> {
    fn default() -> Self {
        Self {
            current_seed: None,
            cache: None,
            dataset: None,
            cache_large_pages: false,
            dataset_large_pages: false,
        }
    }
}

impl<B: RxAllocBackend> MinerAllocState<B> {
    fn using_large_pages(&self, mode: RandomXMode) -> bool {
        match mode {
            RandomXMode::Light => self.cache_large_pages,
            RandomXMode::FullMemory => self.dataset_large_pages,
        }
    }

    fn needs_init(&self, mode: RandomXMode, seed: Hash32) -> bool {
        self.current_seed != Some(seed)
            || self.cache.is_none()
            || (mode == RandomXMode::FullMemory && self.dataset.is_none())
    }

    fn drop_dataset(&mut self) {
        self.dataset = None;
        self.dataset_large_pages = false;
    }

    fn clear(&mut self) {
        // Drop dataset before cache because `RandomXDataset` holds a reference to `RandomXCache`.
        self.dataset = None;
        self.cache = None;
        self.current_seed = None;
        self.cache_large_pages = false;
        self.dataset_large_pages = false;
    }

    fn ensure_seed(
        &mut self,
        mode: RandomXMode,
        base_flags: RandomXFlag,
        backend: &B,
        seed: Hash32,
    ) -> Result<(), PowError> {
        let lp_flags = base_flags | RandomXFlag::FLAG_LARGE_PAGES;
        let seed_changed = self.current_seed != Some(seed) || self.cache.is_none();
        if seed_changed {
            // Release old epoch's dataset + cache first so tight hugepage hosts aren't starved.
            self.clear();
            let (cache, got_lp) = match backend.alloc_cache(lp_flags, &seed) {
                Ok(c) => (c, true),
                Err(_) => (backend.alloc_cache(base_flags, &seed)?, false),
            };
            self.cache = Some(cache);
            self.cache_large_pages = got_lp;
            self.current_seed = Some(seed);
        }

        if mode == RandomXMode::FullMemory && self.dataset.is_none() {
            let cache_ref = self.cache.clone().expect("cache initialized");
            match backend.alloc_dataset(lp_flags, &cache_ref) {
                Ok(dataset) => {
                    self.dataset = Some(dataset);
                    self.dataset_large_pages = true;
                }
                Err(_) => {
                    // On tight hugepage budgets (e.g. 1,040..1,167 2 MiB pages), release the
                    // cache's 128 hugepages and retry so the 2 GiB dataset takes priority.
                    if self.cache_large_pages {
                        drop(cache_ref);
                        self.cache = None;
                        self.cache_large_pages = false;
                        let std_cache = backend.alloc_cache(base_flags, &seed)?;
                        match backend.alloc_dataset(lp_flags, &std_cache) {
                            Ok(dataset) => {
                                self.cache = Some(std_cache);
                                self.dataset = Some(dataset);
                                self.dataset_large_pages = true;
                                return Ok(());
                            }
                            Err(_) => {
                                self.cache = Some(std_cache);
                            }
                        }
                    }
                    let cur_cache = self.cache.as_ref().expect("cache initialized");
                    let dataset = backend.alloc_dataset(base_flags, cur_cache)?;
                    self.dataset = Some(dataset);
                    self.dataset_large_pages = false;
                }
            }
        }

        Ok(())
    }
}

/// Draw a fresh cryptographically random 64-bit starting nonce for a mining template.
///
/// Used by `get_block_template`, continuous CLI miners, and the GUI miner so multiple LAN rigs
/// mining against the same node (even to the same payout address) scan independent regions of
/// the 64-bit nonce space with zero duplicate work.
pub fn random_start_nonce() -> u64 {
    OsRng.next_u64()
}

/// Multi-threaded production RandomX miner supporting both Light (~256 MB) and Full-Memory (2 GB) modes.
///
/// Caches the active epoch's `RandomXCache` (and `RandomXDataset` in `FullMemory` mode) so
/// successive block templates within the same 2,048-block epoch share the initialized memory
/// across all `N` worker threads without re-initializing.
pub struct RandomXMiner {
    mode: RandomXMode,
    flags: RandomXFlag,
    alloc: MinerAllocState<RealRxBackend>,
    idle: Option<Arc<IdleGate>>,
}

impl RandomXMiner {
    pub fn new(mode: RandomXMode) -> Self {
        let flags = recommended_flags();
        Self {
            mode,
            flags,
            alloc: MinerAllocState::default(),
            idle: None,
        }
    }

    pub fn set_idle_gate(&mut self, gate: Option<Arc<IdleGate>>) {
        self.idle = gate;
    }

    pub fn mode(&self) -> RandomXMode {
        self.mode
    }

    /// Returns `true` if the active primary RandomX backing structure (cache in `Light` mode,
    /// 2 GB dataset in `FullMemory` mode) is allocated with OS Large Pages (2 MB TLB).
    pub fn using_large_pages(&self) -> bool {
        self.alloc.using_large_pages(self.mode)
    }

    /// Switch between Light and FullMemory mode.
    /// Dropping back to Light immediately frees the 2 GB dataset allocation.
    pub fn set_mode(&mut self, mode: RandomXMode) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        if mode == RandomXMode::Light {
            self.alloc.drop_dataset();
        }
    }

    /// Ensure the cache (and 2 GB dataset in `FullMemory` mode) is initialized for `seed`.
    /// Attempts OS Large Pages automatically and falls back cleanly to standard pages if unavailable.
    pub fn ensure_seed(&mut self, seed: Hash32) -> Result<(), PowError> {
        let changed = self.alloc.needs_init(self.mode, seed);
        self.alloc
            .ensure_seed(self.mode, self.flags, &RealRxBackend, seed)?;
        if changed {
            eprintln!(
                "[randomx] mode={:?} large_pages={} flags={:?}",
                self.mode,
                self.using_large_pages(),
                self.flags
            );
        }
        Ok(())
    }

    fn create_worker_vm(&self) -> Result<RandomXVM, PowError> {
        // NOTE: Do NOT pass `FLAG_LARGE_PAGES` to `RandomXVM::new` on `randomx-rs 1.6.0`: unlike
        // `RandomXCache::new` and `RandomXDataset::new`, `RandomXVM::new` does not check whether
        // `randomx_create_vm` returned NULL if a thread's 2 MiB scratchpad hugepage alloc fails.
        match self.mode {
            RandomXMode::Light => {
                let cache = self
                    .alloc
                    .cache
                    .as_ref()
                    .ok_or_else(|| PowError::RandomX("cache not initialized".into()))?;
                RandomXVM::new(self.flags, Some(cache.0.clone()), None)
                    .map_err(|e| PowError::RandomX(e.to_string()))
            }
            RandomXMode::FullMemory => {
                let dataset = self
                    .alloc
                    .dataset
                    .as_ref()
                    .ok_or_else(|| PowError::RandomX("dataset not initialized".into()))?;
                let vm_flags = self.flags | RandomXFlag::FLAG_FULL_MEM;
                RandomXVM::new(vm_flags, None, Some(dataset.0.clone()))
                    .map_err(|e| PowError::RandomX(e.to_string()))
            }
        }
    }

    /// Compute the RandomX hash of a single header using the miner's active mode.
    pub fn hash_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<Hash32, PowError> {
        self.ensure_seed(seed)?;
        let vm = self.create_worker_vm()?;
        let bytes = header.to_bytes();
        let out = vm
            .calculate_hash(&bytes)
            .map_err(|e| PowError::RandomX(e.to_string()))?;
        out.try_into()
            .map_err(|_| PowError::RandomX("unexpected hash length".into()))
    }

    /// Verify a header using the miner's active mode.
    pub fn verify_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<bool, PowError> {
        let hash = self.hash_header(seed, header)?;
        hash_meets_target(&hash, header.target_bits)
    }

    /// Mine `template_header` across `threads` CPU worker threads sharing the initialized
    /// RandomX cache (Light mode) or 2 GB dataset (FullMemory mode).
    ///
    /// - Stops immediately when `cancel` becomes `true` (returns `Ok(None)`) or when any worker
    ///   discovers a valid nonce meeting `template_header.target_bits` (returns `Ok(Some((header, hash)))`).
    /// - Increments `hash_counter` live on every hash across all workers.
    /// - Does NOT mutate `cancel` when a block is found, so continuous mining loops can keep reusing `cancel`.
    pub fn mine_header(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
    ) -> Result<Option<(BlockHeader, Hash32)>, PowError> {
        self.mine_header_tracked(seed, template_header, threads, cancel, hash_counter, None)
    }

    /// Like [`Self::mine_header`], but additionally records the highest approximate hash
    /// difficulty observed across all workers into `best_diff` (used by miner telemetry).
    pub fn mine_header_tracked(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
        best_diff: Option<Arc<AtomicU64>>,
    ) -> Result<Option<(BlockHeader, Hash32)>, PowError> {
        // Validate target_bits up front before spawning workers.
        let target = bits_to_target(template_header.target_bits)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(None);
        }

        self.ensure_seed(seed)?;
        let worker_count = threads.max(1);
        let start_nonce = template_header.nonce;

        if worker_count == 1 && self.idle.is_none() {
            let vm = self.create_worker_vm()?;
            let mut hdr = template_header;
            let mut hdr_bytes = hdr.to_bytes();
            let mut local_best = best_diff
                .as_ref()
                .map(|b| b.load(Ordering::Relaxed))
                .unwrap_or(0);
            while !cancel.load(Ordering::Acquire) {
                hdr_bytes[BlockHeader::NONCE_OFFSET..BlockHeader::BYTE_LEN]
                    .copy_from_slice(&hdr.nonce.to_le_bytes());
                let out = vm
                    .calculate_hash(&hdr_bytes)
                    .map_err(|e| PowError::RandomX(e.to_string()))?;
                let hash: Hash32 = out
                    .try_into()
                    .map_err(|_| PowError::RandomX("unexpected hash length".into()))?;
                hash_counter.fetch_add(1, Ordering::Relaxed);
                if let Some(ref bd) = best_diff {
                    let d = hash_difficulty_approx(&hash);
                    if d > local_best {
                        local_best = d;
                        bd.fetch_max(d, Ordering::Relaxed);
                    }
                }
                if U256::from_be_bytes(&hash) <= target {
                    return Ok(Some((hdr, hash)));
                }
                hdr.nonce = hdr.nonce.wrapping_add(1);
            }
            return Ok(None);
        }

        let found_flag = Arc::new(AtomicBool::new(false));
        let winner: Arc<Mutex<Option<(BlockHeader, Hash32)>>> = Arc::new(Mutex::new(None));
        let first_err: Arc<Mutex<Option<PowError>>> = Arc::new(Mutex::new(None));

        let mode = self.mode;
        // Keep `self.flags` without `FLAG_LARGE_PAGES` for worker VMs (see `create_worker_vm`).
        let flags = self.flags;
        let shared_cache = self.alloc.cache.clone();
        let shared_dataset = self.alloc.dataset.clone();
        let idle = self.idle.clone();

        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let idle_w = idle.clone();
            let cancel_w = Arc::clone(&cancel);
            let found_w = Arc::clone(&found_flag);
            let counter_w = Arc::clone(&hash_counter);
            let winner_w = Arc::clone(&winner);
            let err_w = Arc::clone(&first_err);
            let cache_w = shared_cache.clone();
            let dataset_w = shared_dataset.clone();
            let best_w = best_diff.clone();
            let mut hdr = template_header.clone();
            hdr.nonce = start_nonce.wrapping_add(worker_idx as u64);
            let step = worker_count as u64;

            handles.push(thread::spawn(move || {
                let vm_res = match mode {
                    RandomXMode::Light => {
                        let c = cache_w.expect("shared cache present");
                        RandomXVM::new(flags, Some(c.0), None)
                    }
                    RandomXMode::FullMemory => {
                        let d = dataset_w.expect("shared dataset present");
                        RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(d.0))
                    }
                };
                let vm = match vm_res {
                    Ok(vm) => vm,
                    Err(e) => {
                        let mut slot = err_w.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(PowError::RandomX(e.to_string()));
                        }
                        found_w.store(true, Ordering::SeqCst);
                        return;
                    }
                };

                let mut local_best = best_w
                    .as_ref()
                    .map(|b| b.load(Ordering::Relaxed))
                    .unwrap_or(0);
                let mut hdr_bytes = hdr.to_bytes();
                if let Some(g) = &idle_w {
                    g.lower_current_thread_priority();
                }
                while !cancel_w.load(Ordering::Acquire) && !found_w.load(Ordering::Acquire) {
                    if let Some(g) = &idle_w {
                        if !g.wait_until_allowed(worker_idx, worker_count, &[&cancel_w, &found_w]) {
                            break;
                        }
                    }
                    hdr_bytes[BlockHeader::NONCE_OFFSET..BlockHeader::BYTE_LEN]
                        .copy_from_slice(&hdr.nonce.to_le_bytes());
                    let out = match vm.calculate_hash(&hdr_bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX(e.to_string()));
                            }
                            found_w.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    let hash: Hash32 = match out.try_into() {
                        Ok(h) => h,
                        Err(_) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX("unexpected hash length".into()));
                            }
                            found_w.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    counter_w.fetch_add(1, Ordering::Relaxed);

                    if let Some(ref bd) = best_w {
                        let d = hash_difficulty_approx(&hash);
                        if d > local_best {
                            local_best = d;
                            bd.fetch_max(d, Ordering::Relaxed);
                        }
                    }

                    if U256::from_be_bytes(&hash) <= target {
                        let mut slot = winner_w.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some((hdr, hash));
                            found_w.store(true, Ordering::SeqCst);
                        }
                        return;
                    }
                    hdr.nonce = hdr.nonce.wrapping_add(step);
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        if let Some(err) = first_err.lock().unwrap().take() {
            return Err(err);
        }
        let result = winner.lock().unwrap().take();
        Ok(result)
    }

    /// Mine `template_header` continuously across `threads` CPU workers restricted to the disjoint
    /// nonce interval `[nonce_start, nonce_end]`.
    ///
    /// Unlike solo [`Self::mine_header`], discovering a hash meeting `share_target` sends a
    /// [`PoolShareHit`] on `share_tx` and continues scanning remaining nonces until `cancel` is set
    /// (new job arrived / stop requested) or the assigned nonce slice is exhausted.
    #[allow(clippy::too_many_arguments)]
    pub fn mine_pool_range(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        nonce_start: u64,
        nonce_end: u64,
        share_target: U256,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
        best_diff: Option<Arc<AtomicU64>>,
        share_tx: std::sync::mpsc::Sender<PoolShareHit>,
    ) -> Result<(), PowError> {
        let _ = self.mine_pool_range_with_sink(
            seed,
            template_header,
            nonce_start,
            nonce_end,
            share_target,
            0,
            threads,
            cancel,
            hash_counter,
            best_diff,
            None,
            move |hit| {
                let _ = share_tx.send(hit);
            },
        )?;
        Ok(())
    }

    /// Variant of [`Self::mine_pool_range`] that polls `live_share_diff` on every hash iteration
    /// so pool VarDiff changes take effect immediately without canceling or restarting workers.
    #[allow(clippy::too_many_arguments)]
    pub fn mine_pool_range_dynamic(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        nonce_start: u64,
        nonce_end: u64,
        share_target: U256,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
        best_diff: Option<Arc<AtomicU64>>,
        live_share_diff: Option<Arc<AtomicU64>>,
        share_tx: std::sync::mpsc::Sender<PoolShareHit>,
    ) -> Result<(), PowError> {
        let initial_diff = live_share_diff
            .as_ref()
            .map(|d| d.load(Ordering::Relaxed))
            .unwrap_or(0);
        let _ = self.mine_pool_range_with_sink(
            seed,
            template_header,
            nonce_start,
            nonce_end,
            share_target,
            initial_diff,
            threads,
            cancel,
            hash_counter,
            best_diff,
            live_share_diff,
            move |hit| {
                let _ = share_tx.send(hit);
            },
        )?;
        Ok(())
    }

    /// Internal callback-based pool range scanner used by the pool client so qualified shares and
    /// full block solutions can be routed without spawning per-job forwarding threads.
    ///
    /// Returns `Ok(true)` if the entire `[nonce_start, nonce_end]` range was exhausted without
    /// cancellation, or `Ok(false)` if cancelled or empty.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mine_pool_range_with_sink<F>(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        nonce_start: u64,
        nonce_end: u64,
        initial_share_target: U256,
        initial_share_diff: u64,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
        best_diff: Option<Arc<AtomicU64>>,
        live_share_diff: Option<Arc<AtomicU64>>,
        on_hit: F,
    ) -> Result<bool, PowError>
    where
        F: Fn(PoolShareHit) + Send + Sync + 'static,
    {
        bits_to_target(template_header.target_bits)?;
        if cancel.load(Ordering::Acquire) || nonce_start > nonce_end {
            return Ok(false);
        }

        self.ensure_seed(seed)?;
        let worker_count = threads.max(1);
        let first_err: Arc<Mutex<Option<PowError>>> = Arc::new(Mutex::new(None));
        let on_hit = Arc::new(on_hit);

        let mode = self.mode;
        // Keep `self.flags` without `FLAG_LARGE_PAGES` for worker VMs (see `create_worker_vm`).
        let flags = self.flags;
        let shared_cache = self.alloc.cache.clone();
        let shared_dataset = self.alloc.dataset.clone();
        let idle = self.idle.clone();

        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let idle_w = idle.clone();
            let cancel_w = Arc::clone(&cancel);
            let counter_w = Arc::clone(&hash_counter);
            let best_w = best_diff.clone();
            let live_diff_w = live_share_diff.clone();
            let err_w = Arc::clone(&first_err);
            let hit_cb = Arc::clone(&on_hit);
            let cache_w = shared_cache.clone();
            let dataset_w = shared_dataset.clone();
            let Some(worker_start) = nonce_start.checked_add(worker_idx as u64) else {
                continue;
            };
            if worker_start > nonce_end {
                continue;
            }
            let mut hdr = template_header.clone();
            hdr.nonce = worker_start;
            let step = worker_count as u64;

            handles.push(thread::spawn(move || {
                let vm_res = match mode {
                    RandomXMode::Light => {
                        let c = cache_w.expect("shared cache present");
                        RandomXVM::new(flags, Some(c.0), None)
                    }
                    RandomXMode::FullMemory => {
                        let d = dataset_w.expect("shared dataset present");
                        RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(d.0))
                    }
                };
                let vm = match vm_res {
                    Ok(vm) => vm,
                    Err(e) => {
                        let mut slot = err_w.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(PowError::RandomX(e.to_string()));
                        }
                        return;
                    }
                };

                let mut hdr_bytes = hdr.to_bytes();
                let mut active_share_target = initial_share_target;
                let mut cached_diff: u64 = initial_share_diff;
                let mut local_best: u64 = best_w
                    .as_ref()
                    .map(|b| b.load(Ordering::Relaxed))
                    .unwrap_or(0);

                if let Some(g) = &idle_w {
                    g.lower_current_thread_priority();
                }
                while !cancel_w.load(Ordering::Acquire) {
                    if let Some(g) = &idle_w {
                        if !g.wait_until_allowed(worker_idx, worker_count, &[&cancel_w]) {
                            break;
                        }
                    }
                    if let Some(ref d_atom) = live_diff_w {
                        let d = d_atom.load(Ordering::Relaxed);
                        if d > 0 && d != cached_diff {
                            cached_diff = d;
                            if let Ok(t) = effective_share_target(d, hdr.target_bits) {
                                active_share_target = t;
                            }
                        }
                    }
                    hdr_bytes[BlockHeader::NONCE_OFFSET..BlockHeader::BYTE_LEN]
                        .copy_from_slice(&hdr.nonce.to_le_bytes());
                    let out = match vm.calculate_hash(&hdr_bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX(e.to_string()));
                            }
                            break;
                        }
                    };
                    let hash: Hash32 = match out.try_into() {
                        Ok(h) => h,
                        Err(_) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX("unexpected hash length".into()));
                            }
                            break;
                        }
                    };
                    counter_w.fetch_add(1, Ordering::Relaxed);

                    if let Some(ref bd) = best_w {
                        let d = hash_difficulty_approx(&hash);
                        if d > local_best {
                            local_best = d;
                            bd.fetch_max(d, Ordering::Relaxed);
                        }
                    }

                    if U256::from_be_bytes(&hash) <= active_share_target {
                        hit_cb(PoolShareHit {
                            nonce: hdr.nonce,
                            hash,
                        });
                    }

                    match hdr.nonce.checked_add(step) {
                        Some(next) if next <= nonce_end => hdr.nonce = next,
                        _ => break,
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        if let Some(err) = first_err.lock().unwrap().take() {
            return Err(err);
        }
        Ok(!cancel.load(Ordering::Acquire))
    }
}

/// Convenience one-shot helper for parallel RandomX header mining.
/// For continuous mining across multiple blocks in the same epoch, prefer reusing a `RandomXMiner`
/// so the 2 GB dataset is initialized only once per epoch.
pub fn mine_header_parallel(
    seed: Hash32,
    header: BlockHeader,
    threads: usize,
    full_mem: bool,
    cancel: Arc<AtomicBool>,
    hash_counter: Arc<AtomicU64>,
) -> Result<Option<(BlockHeader, Hash32)>, PowError> {
    let mode = if full_mem {
        RandomXMode::FullMemory
    } else {
        RandomXMode::Light
    };
    let mut miner = RandomXMiner::new(mode);
    miner.mine_header(seed, header, threads, cancel, hash_counter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle::PARKED_POLL;
    use crate::params::Network;
    use std::time::{Duration, Instant};

    #[test]
    fn compact_target_roundtrip_and_zero_rejection() {
        for &bits in &[
            0x200f_ffffu32,
            0x1f7f_ffff,
            0x1e0f_ffff,
            0x1d00_ffff,
            0x0101_0000,
        ] {
            let target = bits_to_target(bits).unwrap();
            assert_eq!(target_to_bits(target), bits);
        }
        // Zero-decoding or negative-mantissa bits must be rejected (L-18: target > 0 required).
        assert!(bits_to_target(0x0000_0000).is_err());
        assert!(bits_to_target(0x0100_0001).is_err());
        assert!(bits_to_target(0x0100_ffff).is_err());
        assert!(bits_to_target(0x0200_0001).is_err());
        assert!(bits_to_target(0x0200_00ff).is_err());
        assert!(work_from_bits(0x0100_0001).is_err());
        assert!(work_from_bits(0x0200_0001).is_err());
        assert_eq!(bits_to_target(0x0200_0100).unwrap(), U256::ONE);
        assert!(bits_to_target(0x1e80_0000).is_err());
        assert!(bits_to_target(0x2100_0001).is_err());
        // Encoding zero produces smallest valid non-zero target (U256::ONE).
        assert_eq!(
            bits_to_target(target_to_bits(U256::ZERO)).unwrap(),
            U256::ONE
        );
        // work(U256::ONE) = floor(2^256 / 2) = 2^255 fits cleanly in U256 without overflow.
        let mut expected_max_work_bytes = [0u8; 32];
        expected_max_work_bytes[0] = 0x80;
        assert_eq!(
            work_from_bits(0x0101_0000).unwrap(),
            U256::from_be_bytes(&expected_max_work_bytes)
        );
    }

    #[test]
    fn u256_mul_div_avoids_intermediate_overflow() {
        // Value near U256::MAX where naive `saturating_mul_u64` would overflow before division.
        let huge = U256::MAX.div_u64(10);
        let res = huge.mul_div_u64(1000, 1000);
        assert_eq!(res, huge);

        let scaled = huge.mul_div_u64(500, 1000);
        assert_eq!(scaled, huge.div_u64(2));
    }

    #[test]
    fn lwma_adjusts_direction_and_handles_edge_cases() {
        let params = NetworkParams::for_network(Network::Devnet);
        let base_bits = 0x1f0f_ffff;
        let base_target = bits_to_target(base_bits).unwrap();

        // Blocks mined 3x too fast -> target should decrease (harder).
        let fast: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 100, // 100s vs 300s target
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let harder = bits_to_target(next_target_bits(&params, &fast)).unwrap();
        assert!(harder < base_target);
        // Single-block clamp: never harder than 2x tip (within compact-bits 23-bit mantissa precision).
        let min_step_compact = bits_to_target(target_to_bits(base_target.div_u64(2))).unwrap();
        assert!(harder >= min_step_compact);

        // Blocks mined 2x too slow -> target should increase (easier).
        let slow: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 600, // 600s vs 300s target
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let easier = bits_to_target(next_target_bits(&params, &slow)).unwrap();
        assert!(easier > base_target);

        // Edge case 1: backwards timestamps (allowed by MTP-11) & huge gaps must not panic.
        let chaotic: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: if i % 2 == 0 { 2_000_000 } else { 1_000_000 },
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let chaotic_bits = next_target_bits(&params, &chaotic);
        assert!(bits_to_target(chaotic_bits).is_ok());

        // Edge case 2: extreme maximum difficulty (target = 1) must not panic or overflow.
        let extreme_hard: Vec<BlockHeader> = (0..5)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i, // 1s blocks at max difficulty
                target_bits: 0x0101_0000,
                nonce: 0,
            })
            .collect();
        let hard_bits = next_target_bits(&params, &extreme_hard);
        assert_eq!(bits_to_target(hard_bits).unwrap(), U256::ONE);

        // Edge case 3: tip target above max_target must clamp safely without panicking.
        let mut strict_params = params;
        strict_params.max_target_bits = 0x1e0f_ffff;
        let above_max: Vec<BlockHeader> = (0..5)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 3000,
                target_bits: 0x207f_ffff, // easier than max_target_bits
                nonce: 0,
            })
            .collect();
        let clamped_bits = next_target_bits(&strict_params, &above_max);
        assert!(
            bits_to_target(clamped_bits).unwrap()
                <= bits_to_target(strict_params.max_target_bits).unwrap()
        );
    }

    #[test]
    fn distinct_networks_have_distinct_genesis_randomx_seeds() {
        let p_main = NetworkParams::for_network(Network::Mainnet);
        let p_test = NetworkParams::for_network(Network::Testnet);
        let p_dev = NetworkParams::for_network(Network::Devnet);
        let mut p_main_ts = p_main;
        p_main_ts.genesis_timestamp += 1;

        assert_ne!(genesis_randomx_seed(&p_main), genesis_randomx_seed(&p_test));
        assert_ne!(genesis_randomx_seed(&p_test), genesis_randomx_seed(&p_dev));
        assert_ne!(genesis_randomx_seed(&p_main), genesis_randomx_seed(&p_dev));
        assert_ne!(
            genesis_randomx_seed(&p_main),
            genesis_randomx_seed(&p_main_ts)
        );
    }

    #[test]
    fn idle_gate_parks_and_resumes_workers_at_zero_partial_and_full_speed() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: params.genesis_timestamp + 10,
            target_bits: 0x1d00ffff,
            nonce: 0,
        };
        let gate = IdleGate::manual(0);
        let cancel = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let (cancel_t, hashes_t, gate_t) =
            (Arc::clone(&cancel), Arc::clone(&hashes), Arc::clone(&gate));
        let worker = thread::spawn(move || {
            let mut miner = RandomXMiner::new(RandomXMode::Light);
            miner.set_idle_gate(Some(gate_t));
            miner.mine_header(seed, template, 2, cancel_t, hashes_t)
        });
        let wait_for = |what: &str, cond: &dyn Fn() -> bool| {
            let start = Instant::now();
            while !cond() {
                assert!(start.elapsed() < Duration::from_secs(30), "{what}");
                thread::sleep(Duration::from_millis(1));
            }
        };

        wait_for("both parked at 0", &|| gate.parked_workers() == 2);
        assert_eq!(hashes.load(Ordering::Relaxed), 0);

        gate.set_speed_permille(500);
        wait_for("one parked at 500", &|| gate.parked_workers() == 1);
        let h = hashes.load(Ordering::Relaxed);
        wait_for("worker 0 hashes at 500", &|| {
            hashes.load(Ordering::Relaxed) > h + 3
        });
        assert_eq!(gate.parked_workers(), 1);

        gate.set_speed_permille(1000);
        wait_for("none parked at 1000", &|| gate.parked_workers() == 0);
        let h = hashes.load(Ordering::Relaxed);
        wait_for("both hash at 1000", &|| {
            hashes.load(Ordering::Relaxed) > h + 3
        });

        gate.set_speed_permille(0);
        wait_for("both parked again", &|| gate.parked_workers() == 2);
        let frozen = hashes.load(Ordering::Relaxed);
        thread::sleep(PARKED_POLL);
        assert_eq!(hashes.load(Ordering::Relaxed), frozen);
        assert_eq!(gate.parked_workers(), 2);

        cancel.store(true, Ordering::SeqCst);
        assert!(worker.join().unwrap().unwrap().is_none());
        assert_eq!(gate.parked_workers(), 0);
    }

    #[test]
    fn block_found_while_sibling_parked_returns_without_waiting_for_load() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: params.genesis_timestamp + 10,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let gate = IdleGate::manual(500);
        assert!(gate.worker_allowed(0, 2) && !gate.worker_allowed(1, 2));
        let cancel = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        miner.set_idle_gate(Some(Arc::clone(&gate)));
        miner.ensure_seed(seed).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (cancel_t, hashes_t) = (Arc::clone(&cancel), Arc::clone(&hashes));
        let worker = thread::spawn(move || {
            let res = miner.mine_header(seed, template, 2, cancel_t, hashes_t);
            let _ = tx.send(Instant::now());
            res
        });
        let mut last_hash_at = Instant::now();
        let mut seen = 0;
        let returned_at = loop {
            if let Ok(at) = rx.try_recv() {
                break Some(at);
            }
            let h = hashes.load(Ordering::Relaxed);
            if h != seen {
                seen = h;
                last_hash_at = Instant::now();
            }
            if seen > 0 && last_hash_at.elapsed() > PARKED_POLL * 10 {
                break None;
            }
            thread::sleep(std::time::Duration::from_millis(1));
        };
        cancel.store(true, Ordering::SeqCst);
        let found = worker.join().unwrap().unwrap();
        let returned_at = returned_at.expect("mine_header kept waiting on the parked worker");
        assert!(found.is_some());
        assert!(
            returned_at.saturating_duration_since(last_hash_at) <= PARKED_POLL * 2,
            "returned {:?} after the last hash",
            returned_at.saturating_duration_since(last_hash_at)
        );
    }

    #[test]
    fn single_worker_idle_mining_keeps_caller_thread_priority() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: params.genesis_timestamp + 10,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let before = caller_nice();
        let gate = IdleGate::manual(1000);
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        miner.set_idle_gate(Some(Arc::clone(&gate)));
        let found = miner
            .mine_header(
                seed,
                template,
                1,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(0)),
            )
            .unwrap();
        assert!(found.is_some());
        assert_eq!(caller_nice(), before);
        let lowered = gate.lowered_threads();
        assert_eq!(lowered.len(), 1);
        assert_ne!(lowered[0], thread::current().id());
    }

    #[cfg(target_os = "linux")]
    fn caller_nice() -> i32 {
        unsafe {
            let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
            libc::getpriority(libc::PRIO_PROCESS, tid)
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn caller_nice() -> i32 {
        0
    }

    #[test]
    fn multithreaded_light_miner_finds_valid_nonce_and_cancels() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: params.genesis_timestamp + 10,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let found = miner
            .mine_header(
                seed,
                template.clone(),
                2,
                Arc::clone(&cancel),
                Arc::clone(&hashes),
            )
            .expect("mine")
            .expect("should find easy devnet block");

        assert!(hashes.load(Ordering::Relaxed) >= 1);
        assert!(!cancel.load(Ordering::Relaxed));

        // Independently verify with Light RandomXEngine.
        let mut verifier = RandomXEngine::new();
        assert!(verifier.verify_header(seed, &found.0).unwrap());
        assert_eq!(verifier.hash_header(seed, &found.0).unwrap(), found.1);

        // Pre-cancelled mine returns None immediately.
        cancel.store(true, Ordering::SeqCst);
        let none = miner
            .mine_header(seed, template, 2, Arc::clone(&cancel), Arc::clone(&hashes))
            .expect("cancelled mine");
        assert!(none.is_none());
    }

    #[test]
    fn full_memory_dataset_matches_light_mode_and_mines_parallel() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0x12; 32],
            merkle_root: [0x34; 32],
            timestamp: params.genesis_timestamp + 42,
            target_bits: params.initial_target_bits,
            nonce: 100,
        };

        let mut light = RandomXEngine::new();
        let light_hash = light.hash_header(seed, &template).expect("light hash");

        let mut full_miner = RandomXMiner::new(RandomXMode::FullMemory);
        let full_hash = full_miner
            .hash_header(seed, &template)
            .expect("full-mem hash");
        assert_eq!(
            light_hash, full_hash,
            "Full-Memory 2 GB dataset hash must exactly equal Light mode hash"
        );

        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let (solved_hdr, solved_hash) = full_miner
            .mine_header(seed, template, 4, Arc::clone(&cancel), Arc::clone(&counter))
            .expect("full-mem parallel mine")
            .expect("should find easy devnet block");

        assert!(counter.load(Ordering::Relaxed) >= 1);
        assert!(light.verify_header(seed, &solved_hdr).unwrap());
        assert_eq!(light.hash_header(seed, &solved_hdr).unwrap(), solved_hash);

        // Switching back to Light drops dataset cleanly.
        full_miner.set_mode(RandomXMode::Light);
        assert_eq!(full_miner.mode(), RandomXMode::Light);
    }

    #[test]
    fn lwma_resists_timestamp_alternation_attack() {
        let params = NetworkParams::for_network(Network::Mainnet);
        let max_target = bits_to_target(params.max_target_bits).unwrap();
        let initial_target = bits_to_target(params.initial_target_bits).unwrap();

        let make_hdr = |ts: u64, bits: u32| BlockHeader {
            version: 1,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            timestamp: ts,
            target_bits: bits,
            nonce: 0,
        };

        // Simulate 420 blocks mined at constant 300s real intervals where an attacker
        // alternates `now + 600` (max future) and `MTP_11 + 1` (minimum valid timestamp).
        let t0 = params.genesis_timestamp;
        let mut headers = vec![make_hdr(t0, params.initial_target_bits)];
        for h in 1..=420u64 {
            let real_now = t0 + h * params.target_block_time_secs;
            let recent_start = headers.len().saturating_sub(LWMA_WINDOW + 1);
            let bits = next_target_bits(&params, &headers[recent_start..]);

            let mtp_start = headers.len().saturating_sub(11);
            let mut times: Vec<u64> = headers[mtp_start..].iter().map(|x| x.timestamp).collect();
            times.sort_unstable();
            let mtp = times[times.len() / 2];

            let ts = if h % 2 == 1 { real_now + 600 } else { mtp + 1 };
            headers.push(make_hdr(ts, bits));
        }

        let final_bits = next_target_bits(&params, &headers[headers.len() - (LWMA_WINDOW + 1)..]);
        let final_target = bits_to_target(final_bits).unwrap();

        // With the monotonic `previous_ts` rule, target must stay close to honest (~initial_target)
        // and MUST NOT collapse toward `max_target` (which is >500,000x easier on mainnet).
        assert!(
            final_target < max_target,
            "target collapsed to max_target under timestamp alternation"
        );
        assert!(
            final_target <= initial_target.saturating_mul_u64(2),
            "target drifted more than 2x easier under timestamp alternation: final={final_bits:#010x}"
        );
        assert!(
            final_target.saturating_mul_u64(2) >= initial_target,
            "target drifted more than 2x harder under timestamp alternation: final={final_bits:#010x}"
        );
    }

    #[test]
    fn light_mode_seed_is_initialised_once_per_epoch() {
        struct Counting(std::cell::Cell<u32>);
        impl RxAllocBackend for Counting {
            type Cache = ();
            type Dataset = ();
            fn alloc_cache(&self, _: RandomXFlag, _: &Hash32) -> Result<(), PowError> {
                self.0.set(self.0.get() + 1);
                Ok(())
            }
            fn alloc_dataset(&self, _: RandomXFlag, _: &()) -> Result<(), PowError> {
                self.0.set(self.0.get() + 1);
                Ok(())
            }
        }
        let backend = Counting(std::cell::Cell::new(0));
        let base = RandomXFlag::default();
        for mode in [RandomXMode::Light, RandomXMode::FullMemory] {
            let mut state = MinerAllocState::<Counting>::default();
            let mut inits = 0;
            for epoch in [[1u8; 32], [2u8; 32]] {
                for _ in 0..100 {
                    if state.needs_init(mode, epoch) {
                        inits += 1;
                    }
                    state.ensure_seed(mode, base, &backend, epoch).unwrap();
                }
            }
            assert_eq!(inits, 2, "{mode:?}");
        }
        let mut state = MinerAllocState::<Counting>::default();
        state
            .ensure_seed(RandomXMode::FullMemory, base, &backend, [1; 32])
            .unwrap();
        state.drop_dataset();
        assert!(!state.needs_init(RandomXMode::Light, [1; 32]));
        assert!(state.needs_init(RandomXMode::FullMemory, [1; 32]));
    }

    #[test]
    fn large_page_allocator_epoch_rotation_tight_budget_and_mode_transitions() {
        struct BudgetTracker {
            budget: usize,
            in_use: usize,
            peak: usize,
        }
        struct MockCache {
            lp_pages: usize,
            tracker: Arc<Mutex<BudgetTracker>>,
        }
        impl Drop for MockCache {
            fn drop(&mut self) {
                if self.lp_pages > 0 {
                    let mut g = self.tracker.lock().unwrap();
                    g.in_use = g.in_use.saturating_sub(self.lp_pages);
                }
            }
        }
        #[derive(Clone)]
        struct MockDataset {
            lp_pages: usize,
            _linked_cache: Arc<MockCache>,
            tracker: Arc<Mutex<BudgetTracker>>,
        }
        impl Drop for MockDataset {
            fn drop(&mut self) {
                if self.lp_pages > 0 {
                    let mut g = self.tracker.lock().unwrap();
                    g.in_use = g.in_use.saturating_sub(self.lp_pages);
                }
            }
        }
        struct MockBackend {
            tracker: Arc<Mutex<BudgetTracker>>,
        }
        impl MockBackend {
            fn new(budget: usize) -> Self {
                Self {
                    tracker: Arc::new(Mutex::new(BudgetTracker {
                        budget,
                        in_use: 0,
                        peak: 0,
                    })),
                }
            }
            fn try_reserve(&self, pages: usize) -> Result<usize, PowError> {
                let mut g = self.tracker.lock().unwrap();
                if g.in_use + pages > g.budget {
                    return Err(PowError::RandomX("hugepages exhausted".into()));
                }
                g.in_use += pages;
                g.peak = g.peak.max(g.in_use);
                Ok(pages)
            }
        }
        impl RxAllocBackend for MockBackend {
            type Cache = Arc<MockCache>;
            type Dataset = Arc<MockDataset>;

            fn alloc_cache(
                &self,
                flags: RandomXFlag,
                _seed: &Hash32,
            ) -> Result<Self::Cache, PowError> {
                let lp = if flags.contains(RandomXFlag::FLAG_LARGE_PAGES) {
                    self.try_reserve(128)?
                } else {
                    0
                };
                Ok(Arc::new(MockCache {
                    lp_pages: lp,
                    tracker: Arc::clone(&self.tracker),
                }))
            }

            fn alloc_dataset(
                &self,
                flags: RandomXFlag,
                cache: &Self::Cache,
            ) -> Result<Self::Dataset, PowError> {
                let lp = if flags.contains(RandomXFlag::FLAG_LARGE_PAGES) {
                    self.try_reserve(1040)?
                } else {
                    0
                };
                Ok(Arc::new(MockDataset {
                    lp_pages: lp,
                    _linked_cache: Arc::clone(cache),
                    tracker: Arc::clone(&self.tracker),
                }))
            }
        }

        let base = RandomXFlag::default();
        let e0 = [0x01; 32];
        let e1 = [0x02; 32];

        // 1. 0 hugepages: full clean fallback.
        let b0 = MockBackend::new(0);
        let mut s0 = MinerAllocState::default();
        s0.ensure_seed(RandomXMode::FullMemory, base, &b0, e0)
            .unwrap();
        assert!(!s0.cache_large_pages);
        assert!(!s0.dataset_large_pages);
        assert!(!s0.using_large_pages(RandomXMode::FullMemory));

        // 2. 128 hugepages: Light mode rotates across epochs without losing hugepages.
        let b128 = MockBackend::new(128);
        let mut s128 = MinerAllocState::default();
        s128.ensure_seed(RandomXMode::Light, base, &b128, e0)
            .unwrap();
        assert!(s128.using_large_pages(RandomXMode::Light));
        s128.ensure_seed(RandomXMode::Light, base, &b128, e1)
            .unwrap();
        assert!(s128.using_large_pages(RandomXMode::Light));
        assert_eq!(b128.tracker.lock().unwrap().peak, 128);

        // 3. Tight 1,040-page host: demotes cache to standard pages so the 2 GB dataset gets hugepages.
        let b1040 = MockBackend::new(1040);
        let mut s1040 = MinerAllocState::default();
        s1040
            .ensure_seed(RandomXMode::FullMemory, base, &b1040, e0)
            .unwrap();
        assert!(!s1040.cache_large_pages);
        assert!(s1040.dataset_large_pages);
        assert!(s1040.using_large_pages(RandomXMode::FullMemory));
        // Switching back to Light releases dataset hugepages and reports cache status honestly (`false`).
        s1040.drop_dataset();
        assert!(!s1040.using_large_pages(RandomXMode::Light));
        assert_eq!(b1040.tracker.lock().unwrap().in_use, 0);

        // 4. Exact 1,168-page host (typical Linux setup): epoch rotation frees old 1,168 before allocating new 1,168.
        let b1168 = MockBackend::new(1168);
        let mut s1168 = MinerAllocState::default();
        s1168
            .ensure_seed(RandomXMode::FullMemory, base, &b1168, e0)
            .unwrap();
        assert!(s1168.cache_large_pages && s1168.dataset_large_pages);
        s1168
            .ensure_seed(RandomXMode::FullMemory, base, &b1168, e1)
            .unwrap();
        assert!(s1168.cache_large_pages && s1168.dataset_large_pages);
        assert!(s1168.using_large_pages(RandomXMode::FullMemory));
        assert_eq!(b1168.tracker.lock().unwrap().peak, 1168);

        // Mode toggle Light -> FullMemory restores dataset with large pages cleanly.
        s1168.drop_dataset();
        assert!(s1168.using_large_pages(RandomXMode::Light));
        assert_eq!(b1168.tracker.lock().unwrap().in_use, 128);
        s1168
            .ensure_seed(RandomXMode::FullMemory, base, &b1168, e1)
            .unwrap();
        assert!(s1168.using_large_pages(RandomXMode::FullMemory));
        assert_eq!(b1168.tracker.lock().unwrap().in_use, 1168);
    }
}

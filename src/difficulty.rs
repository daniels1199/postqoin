pub const TARGET_BLOCK_TIME_SECS: u64 = 120;
pub const LWMA_WINDOW: usize = 60;

pub fn initial_target() -> [u8; 32] {
    let mut target = [0xffu8; 32];
    target[0] = 0x00;
    target[1] = 0x0f;
    target[2] = 0xff;
    target
}

pub fn hash_meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    for i in 0..32 {
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true
}

/// Calcula o trabalho computacional estimado de um bloco a partir dos 128 bits superiores do target.
/// Quanto menor o target, maior o trabalho acumulado.
pub fn block_work(target: &[u8; 32]) -> u128 {
    let high = u128::from_be_bytes(target[0..16].try_into().unwrap());
    if high == 0 {
        return u128::MAX;
    }
    (u128::MAX / high).saturating_add(1)
}

/// Calcula o proximo target usando LWMA-60 (aritmetica inteira deterministica).
/// `window_blocks` deve conter os ultimos blocos ordenados do mais antigo para o mais recente
/// (minimo 2 blocos para calcular intervalos; caso contrario retorna o `initial_target()`).
pub fn calculate_lwma_target(window_blocks: &[(u64, [u8; 32])]) -> [u8; 32] {
    if window_blocks.len() < 2 {
        return window_blocks
            .last()
            .map(|(_, t)| *t)
            .unwrap_or_else(initial_target);
    }

    let n = (window_blocks.len() - 1) as u128;
    let t = TARGET_BLOCK_TIME_SECS as i128;
    let max_solvetime = 6 * t;
    let min_solvetime = -6 * t;

    let mut weighted_solvetimes: i128 = 0;
    let mut sum_targets: u128 = 0;

    for i in 1..window_blocks.len() {
        let prev_ts = window_blocks[i - 1].0 as i128;
        let curr_ts = window_blocks[i].0 as i128;
        let target_bytes = &window_blocks[i].1;

        let mut solvetime = curr_ts - prev_ts;
        if solvetime > max_solvetime {
            solvetime = max_solvetime;
        } else if solvetime < min_solvetime {
            solvetime = min_solvetime;
        }

        let weight = i as i128;
        weighted_solvetimes += solvetime * weight;

        let high = u128::from_be_bytes(target_bytes[0..16].try_into().unwrap());
        sum_targets = sum_targets.saturating_add(high);
    }

    // K = N * (N + 1) * T / 2
    let k = (n * (n + 1) * (t as u128)) / 2;

    // Trava minima para evitar divisao por zero ou salto infinito em caso de timestamps identicos
    let min_weighted = (k / 10).max(1) as i128;
    let safe_weighted = weighted_solvetimes.max(min_weighted) as u128;

    let avg_target = sum_targets / n;
    let mut next_high = avg_target.saturating_mul(safe_weighted) / k;
    next_high = next_high.max(1);

    let mut next_target = [0xffu8; 32];
    next_target[0..16].copy_from_slice(&next_high.to_be_bytes());
    next_target
}

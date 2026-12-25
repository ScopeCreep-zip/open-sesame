use super::*;
use crate::v1::test_support::{empty_vault_state, master_key, profile, unlocked};
use sesame_secrets::v1::SecretsStore;
use std::collections::BTreeSet;

const NAMES: [&str; 4] = ["work", "alpha", "beta", "never-activated"];

#[tokio::test]
async fn a_profile_that_is_not_active_has_no_vault() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let error = state.vault_for(&profile("work")).await.err().unwrap();
    assert!(error.to_string().contains("not active"), "{error}");
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_active_profile_that_is_not_unlocked_has_no_vault() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let p = profile("not-unlocked");
    state.active_profiles.insert(p.clone());
    let error = state.vault_for(&p).await.err().unwrap();
    assert!(error.to_string().contains("not unlocked"), "{error}");
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_vault_opens_on_first_use_and_stays_open() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let p = profile("work");
    state.activate_profile(&p);
    assert!(!state.vaults.contains_key(&p));
    state.vault_for(&p).await.unwrap();
    assert!(state.vaults.contains_key(&p));
    state.vault_for(&p).await.unwrap();
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn deactivation_refuses_the_vault_and_reactivation_opens_it_again() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let p = profile("work");
    state.activate_profile(&p);
    state.vault_for(&p).await.unwrap();
    state.deactivate_profile(&p).await.unwrap();
    assert!(state.vault_for(&p).await.is_err());
    assert!(!state.vaults.contains_key(&p));
    // Deactivating what is inactive is not an error.
    state.deactivate_profile(&p).await.unwrap();
    state
        .deactivate_profile(&profile("never-activated"))
        .await
        .unwrap();
    state.activate_profile(&p);
    state.vault_for(&p).await.unwrap();
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_active_profiles_are_the_authorization_set_and_not_the_open_vaults() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let (alpha, beta) = (profile("alpha"), profile("beta"));
    assert_eq!(state.active_profiles().unwrap(), []);
    state.activate_profile(&alpha);
    state.activate_profile(&beta);
    let active = state.active_profiles().unwrap();
    assert_ne!(
        active[0].as_ptr(),
        state.active_profiles.get(&alpha).unwrap().as_ptr()
    );
    assert_eq!(active, [alpha.clone(), beta.clone()]);
    // Authorized, and no vault opened for it.
    assert!(!state.vaults.contains_key(&alpha));
    state.deactivate_profile(&alpha).await.unwrap();
    assert_eq!(state.active_profiles().unwrap(), [beta]);
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn locking_one_profile_leaves_the_others_as_they_are() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    let (alpha, beta) = (profile("alpha"), profile("beta"));
    for p in [&alpha, &beta] {
        state.activate_profile(p);
        state.vault_for(p).await.unwrap();
    }
    state.lock(Some(&alpha)).await.unwrap();
    assert!(!state.master_keys.contains_key(&alpha));
    assert!(!state.vaults.contains_key(&alpha));
    assert!(state.vault_for(&alpha).await.is_err());
    state.vault_for(&beta).await.unwrap();
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_daemons_end_locks_everything_it_holds() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &NAMES);
    for name in ["alpha", "beta"] {
        state.activate_profile(&profile(name));
        state.vault_for(&profile(name)).await.unwrap();
    }
    assert_eq!(
        state.holdings().collect::<BTreeSet<_>>(),
        NAMES.map(profile).iter().collect()
    );
    state.shutdown().await.unwrap();
    assert_eq!(state.holdings().next(), None);
    // Closed to further native work.
    state
        .master_keys
        .insert(profile("alpha"), master_key(vec![1; 32]));
    assert!(state.prepare_vault(&profile("alpha")).await.is_err());
}

#[tokio::test]
async fn each_profiles_vault_is_under_its_own_key() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = empty_vault_state(dir.path());
    let (alpha, beta) = (profile("alpha"), profile("beta"));
    state
        .master_keys
        .insert(alpha.clone(), master_key(vec![0xAA; 32]));
    state
        .master_keys
        .insert(beta.clone(), master_key(vec![0xBB; 32]));
    for (p, value) in [(&alpha, b"value-a"), (&beta, b"value-b")] {
        state.activate_profile(p);
        state
            .vault_for(p)
            .await
            .unwrap()
            .set("key1", value)
            .await
            .unwrap();
    }
    for (p, value) in [(&alpha, b"value-a"), (&beta, b"value-b")] {
        let stored = state
            .vault_for(p)
            .await
            .unwrap()
            .store()
            .get("key1")
            .await
            .unwrap();
        assert!(stored.as_bytes() == value, "wrong secret for {p}");
    }
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn preparing_a_vault_grants_nothing_and_a_failed_preparation_leaves_grants_as_they_were() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(dir.path(), &["work"]);
    let p = profile("work");
    state.prepare_vault(&p).await.unwrap();
    assert!(state.vaults.contains_key(&p));
    assert!(state.vault_for(&p).await.is_err());
    state.activate_profile(&p);
    state.vault_for(&p).await.unwrap();
    // A directory where the database is: the vault does not open.
    state.close_vault(&p).await.unwrap();
    state.activate_profile(&p);
    let database = state.layout.vault_file(&p, VaultFile::Database).unwrap();
    for sidecar in ["db-wal", "db-shm"] {
        let _ = std::fs::remove_file(database.with_extension(sidecar));
    }
    std::fs::remove_file(&database).unwrap();
    std::fs::create_dir(&database).unwrap();
    assert!(state.prepare_vault(&p).await.is_err());
    assert!(state.active_profiles.contains(&p));
    assert!(!state.vaults.contains_key(&p));
    state.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_key_is_verified_against_an_existing_vault_and_changes_nothing_when_it_fails() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = empty_vault_state(dir.path());
    let p = profile("work");
    let (correct, wrong) = (master_key(vec![0x31; 32]), master_key(vec![0x32; 32]));
    // No database yet: any key verifies as "none to open".
    assert!(
        verify(&mut state.preparation, &state.layout, &p, &wrong)
            .await
            .unwrap()
            .is_none()
    );
    state
        .master_keys
        .insert(p.clone(), master_key(vec![0x31; 32]));
    state.activate_profile(&p);
    state
        .vault_for(&p)
        .await
        .unwrap()
        .set("retained", b"original")
        .await
        .unwrap();
    state.lock(Some(&p)).await.unwrap();
    let database = state.layout.vault_file(&p, VaultFile::Database).unwrap();
    let original = std::fs::read(&database).unwrap();
    assert!(
        verify(&mut state.preparation, &state.layout, &p, &wrong)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&database).unwrap(), original);
    let store = verify(&mut state.preparation, &state.layout, &p, &correct)
        .await
        .unwrap()
        .unwrap();
    assert!(
        store.get("retained").await.unwrap().as_bytes() == b"original",
        "retained secret changed"
    );
    // Under the vault's own derivation only.
    let other_hkdf = MasterKey {
        key: SecureBytes::try_new(vec![0x31; 32]).unwrap(),
        hkdf: HkdfAlgorithm::HkdfSha256,
    };
    drop(store);
    assert!(
        verify(&mut state.preparation, &state.layout, &p, &other_hkdf)
            .await
            .is_err()
    );
    state.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_database_whose_presence_is_not_determined_verifies_no_key() {
    let dir = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = empty_vault_state(dir.path());
    let p = profile("work");
    let database = state.layout.vault_file(&p, VaultFile::Database).unwrap();
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    // A link to itself: neither present nor absent.
    std::os::unix::fs::symlink(database.file_name().unwrap(), &database).unwrap();
    let error = verify(
        &mut state.preparation,
        &state.layout,
        &p,
        &master_key(vec![1; 32]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        sesame_types::v1::Diagnostic(&error).to_string(),
        "the presence of the vault database is not determined"
    );
    assert!(sesame_types::v1::PrivateCause::errno(&error).is_some());
    assert!(std::fs::symlink_metadata(&database).unwrap().is_symlink());
    state.shutdown().await.unwrap();
}

#[test]
fn inventory_refusal_preserves_the_holdings_and_never_reports_a_partial_scan() {
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = unlocked(root.path(), &["work"]);
    state.active_profiles.insert(profile("work"));
    let dir = state.layout.vaults_dir().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["work.db", "other.db"] {
        std::fs::write(dir.join(file), []).unwrap();
    }
    for failure in 1..=2 {
        let mut calls = 0;
        let refused = state
            .inventory_with(|| {
                calls += 1;
                if calls == failure { usize::MAX } else { 1 }
            })
            .unwrap_err();
        assert_eq!(calls, failure);
        assert!(refused.report().is_err());
        assert!(state.active_profiles.contains(&profile("work")));
        assert!(state.master_keys.contains_key(&profile("work")));
    }
    let mut calls = 0;
    let inventory = state
        .inventory_with(|| {
            calls += 1;
            1
        })
        .unwrap();
    assert_eq!(calls, 2);
    drop(state);
    assert_eq!(inventory.get(&profile("work")), Some(&false));
    assert_eq!(inventory.get(&profile("other")), Some(&true));
}

#[test]
fn the_inventory_is_every_vault_file_on_disk_and_everything_held() {
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = empty_vault_state(root.path());
    let dir = state.layout.vaults_dir().unwrap();
    // No directory: only what is held.
    state.active_profiles.insert(profile("runtime"));
    let initial = state.inventory().unwrap();
    assert_eq!(initial.iter().len(), 1);
    assert_eq!(initial.get(&profile("runtime")), Some(&true));
    std::fs::create_dir_all(&dir).unwrap();
    for (index, kind) in VaultFile::ALL.into_iter().enumerate() {
        std::fs::write(dir.join(format!("vault{index}.{}", kind.extension())), []).unwrap();
    }
    std::fs::write(dir.join("ignored.db-wal"), []).unwrap();
    std::fs::write(dir.join("ignored.tmp"), []).unwrap();
    state
        .master_keys
        .insert(profile("vault0"), master_key(vec![1; 32]));
    let inventory = state.inventory().unwrap();
    assert_eq!(inventory.iter().len(), VaultFile::ALL.len() + 1);
    assert_eq!(inventory.get(&profile("vault0")), Some(&false));
    for index in 1..VaultFile::ALL.len() {
        assert_eq!(
            inventory.get(&profile(&format!("vault{index}"))),
            Some(&true)
        );
    }
}

#[test]
#[cfg(unix)]
fn inventory_does_not_follow_an_alias_to_a_regular_file() {
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let state = empty_vault_state(root.path());
    let dir = state.layout.vaults_dir().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("regular.db"), []).unwrap();
    std::os::unix::fs::symlink("regular.db", dir.join("alias.db")).unwrap();
    assert_eq!(
        state.inventory().unwrap_err().report().unwrap(),
        sesame_types::v1::InventoryFailure::NotFile
    );
}

#[test]
fn an_inventory_that_is_not_read_is_an_error_and_not_an_empty_one() {
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let state = empty_vault_state(root.path());
    let dir = state.layout.vaults_dir().unwrap();
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::write(&dir, []).unwrap();
    assert!(state.inventory().is_err());
    std::fs::remove_file(&dir).unwrap();
    std::fs::create_dir_all(dir.join("invalid.db")).unwrap();
    assert!(state.inventory().is_err());
}

#[test]
fn partial_unlocks_past_their_deadline_are_swept_and_no_other() {
    use crate::v1::unlock::test_support::{admitted, two_factor};
    use sesame_types::v1::AuthCombineMode;
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let mut state = empty_vault_state(root.path());
    let now = tokio::time::Instant::now();
    for (name, deadline) in [("due", now), ("pending", now + PARTIAL_UNLOCK_TIMEOUT)] {
        let (profile, custody) = admitted(&state.layout, name, &two_factor(AuthCombineMode::All));
        state.partial_unlocks.insert(
            profile,
            PartialUnlock {
                custody,
                received_factors: HashMap::new(),
                deadline,
            },
        );
    }
    state.sweep_expired_partials(now);
    assert!(state.holdings().eq([&profile("pending")]));
}

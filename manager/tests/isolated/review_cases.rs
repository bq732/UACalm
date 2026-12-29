// Recovery, ownership and deletion regressions. Account, ACL and task operations are simulated.
#[cfg(test)]
mod review_cases {
    use super::*;

    #[test]
    fn renamed_owner_keeps_profile_and_record() {
        let mut s = fixture();
        let rec = create_record(&mut s, request(false, true)).unwrap();
        db(|m| {
            let sid = m.accounts.remove(&rec.admin_account).unwrap();
            m.accounts.insert("renamed".into(), sid);
        });
        reset();
        let result = delete_record(&mut s, 0, true);
        let kept = Store::load().unwrap().find(&rec.id).is_some();
        let profile = touched("delete-profile");
        let live = accounts::local_sid("renamed").unwrap() == rec.admin_sid;
        assert!(
            result.is_err() && kept && live && !profile && !touched("delete-task"),
            "同一 SID 仍存在={live}，请求删除资料={profile}，记录保留={kept}，结果={result:?}"
        );
    }

    #[test]
    fn interrupted_rotation_must_not_be_cleared_by_repair() {
        let mut s = fixture();
        let rec = create_record(&mut s, request(false, true)).unwrap();
        db(|m| m.fail = Some("files"));
        assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
        let mut s = Store::load().unwrap();
        reset();
        db(|m| m.fail = Some("register"));
        assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
        let changed = touched("password");
        assert!(changed && touched("register"));
        db(|m| m.fail = None);
        let mut s = Store::load().unwrap();
        let before = s.records[0].pending.clone();
        reset();
        let result = maintain(&mut s, 0, Maintenance::Repair, "");
        let after = Store::load().unwrap().records[0].pending.clone();
        let has_old_task = db(|m| m.tasks.contains_key(&rec.helper_task));
        assert!(
            result.is_err() && after == "密码轮换/修复" && after == before,
            "已模拟改密={changed}，任务仍存在={has_old_task}，修复前={before:?}，修复后={after:?}，结果={result:?}"
        );
        assert!(!touched("password") && !touched("files") && !touched("acl"));
        maintain(&mut s, 0, Maintenance::Rotate, "").unwrap();
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].pending, "修复");
        reset();
        maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
        assert!(Store::load().unwrap().records[0].pending.is_empty());
        assert!(!touched("password"));
    }

    #[test]
    fn rebuild_and_rotation_must_not_block_each_other() {
        let mut s = fixture();
        let rec = create_record(&mut s, request(false, true)).unwrap();
        db(|m| m.fail = Some("register"));
        assert!(maintain(&mut s, 0, Maintenance::Rebuild, "").is_err());
        reset();
        assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
        assert!(!touched("password"));
        db(|m| m.tasks.remove(&rec.helper_task));
        let mut s = Store::load().unwrap();
        let rebuild = maintain(&mut s, 0, Maintenance::Rebuild, "");
        assert!(rebuild.unwrap_err().contains("轮换"));
        db(|m| m.fail = Some("query"));
        assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
        assert!(!touched("password"));
        db(|m| m.fail = Some("register"));
        assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].pending, "密码轮换/任务重建");
        assert!(maintain(&mut s, 0, Maintenance::Rebuild, "").is_err());
        maintain(&mut s, 0, Maintenance::Rotate, "").unwrap();
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].pending, "任务重建");
        reset();
        maintain(&mut s, 0, Maintenance::Rebuild, "").unwrap();
        assert!(Store::load().unwrap().records[0].pending.is_empty());
        assert!(!touched("password"));
    }

    #[test]
    fn retain_ownership_while_shared() {
        let mut s = fixture();
        let owned = create_record(&mut s, request(false, true)).unwrap();
        let mut q = request(false, false);
        q.allowed_users = vec![owned.admin_account.clone()];
        create_record(&mut s, q).unwrap();
        reset();
        assert!(delete_record(&mut s, 0, false)
            .unwrap_err()
            .contains("引用"));
        assert!(!touched("delete-account") && !touched("delete-task"));
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].id, owned.id);
        assert!(s.records[0].admin_created_by_tool && s.records[0].pending.is_empty());
        update_record(&mut s, 1, update(&[])).unwrap();
        delete_record(&mut s, 0, false).unwrap();
        assert!(!accounts::query(&owned.admin_account).unwrap().0);
    }

    #[test]
    fn missing_grantee_does_not_permanently_block_recovery() {
        let mut s = fixture();
        let rec = create_record(&mut s, request(false, false)).unwrap();
        db(|m| m.fail = Some("files"));
        assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
        db(|m| m.accounts.remove("one"));
        let mut s = Store::load().unwrap();
        let repair = maintain(&mut s, 0, Maintenance::Repair, "");
        let mut change = update(&[]);
        change.name = rec.name;
        let revoke = update_record(&mut s, 0, change);
        assert!(
            revoke.is_ok() && grants(&s.records[0]).is_empty(),
            "修复={repair:?}，撤销失效授权={revoke:?}"
        );
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].pending, "修复");
        maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
        assert!(s.records[0].pending.is_empty() && grants(&s.records[0]).is_empty());
    }

    #[test]
    fn inconclusive_sid_check_keeps_profile_and_retry_intent() {
        let mut s = fixture();
        let rec = create_record(&mut s, request(false, true)).unwrap();
        db(|m| m.fail = Some("scan-sid"));
        assert!(delete_record(&mut s, 0, true).is_err());
        assert!(touched("delete-account") && !touched("delete-profile"));
        let mut s = Store::load().unwrap();
        assert_eq!(s.records[0].pending, "删除");
        reset();
        db(|m| m.accounts.insert("renamed".into(), rec.admin_sid));
        assert!(delete_record(&mut s, 0, false).is_err());
        assert!(!touched("delete-profile") && !touched("remove-dir"));
        db(|m| m.accounts.remove("renamed"));
        delete_record(&mut s, 0, false).unwrap();
        assert!(touched("delete-profile") && !touched("delete-account"));
    }

    #[test]
    fn pending_revoke_cannot_grant_or_change_settings() {
        let mut s = fixture();
        let mut q = request(false, false);
        q.allowed_users.push("two".into());
        let rec = create_record(&mut s, q).unwrap();
        db(|m| m.fail = Some("files"));
        assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
        db(|m| {
            m.accounts.insert("one".into(), "S-1-5-21-999".into());
        });
        reset();
        let u = update(&["two"]);
        assert!(update_record(&mut s, 0, u).is_err()); // rename
        for users in [
            vec!["one"],
            vec!["operator"],
            vec![],
            vec!["two", "operator"],
        ] {
            let mut u = update(&users);
            u.name = rec.name.clone();
            assert!(update_record(&mut s, 0, u).is_err());
        }
        let mut u = update(&["two"]);
        u.name = rec.name.clone();
        u.policy = Some(network_change(&rec.admin_account));
        assert!(update_record(&mut s, 0, u).is_err());
        assert!(!touched("write-key") && !touched("policy") && !touched("acl"));
        let revoke = |s: &mut Store| {
            let mut u = update(&["two"]);
            u.name = rec.name.clone();
            update_record(s, 0, u)
        };
        db(|m| m.fail = Some("write-key"));
        assert!(revoke(&mut s).is_err());
        assert_eq!(
            Store::load().unwrap().records[0].allowed_sids,
            rec.allowed_sids
        );
        assert_config(&rec);
        revoke(&mut s).unwrap();
        assert_eq!(grants(&rec), [rec.allowed_sids[1].clone()]);
        assert_ne!(s.records[0].launch_key, rec.launch_key);
        assert_config(&s.records[0]);
        assert_global_task();
        assert_eq!(s.records[0].allowed_users, ["two"]);
        assert_eq!(s.records[0].pending, "修复");
    }

    #[test]
    fn repeated_rotation_error_preserves_policy_checkpoint() {
        let mut s = fixture();
        let mut r = create_record(&mut s, request(false, true)).unwrap();
        r.pending = "策略更新".into();
        s.put(r).unwrap();
        for failure in ["password", "register", "acl"] {
            db(|m| m.fail = Some(failure));
            assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
            s = Store::load().unwrap();
            assert_eq!(s.records[0].pending, "密码轮换/策略更新");
            assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
        }
        maintain(&mut s, 0, Maintenance::Rotate, "").unwrap();
        assert_eq!(Store::load().unwrap().records[0].pending, "策略更新");
        reset();
        maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
        assert!(!touched("policy") && !touched("visibility") && !touched("password"));
    }
}

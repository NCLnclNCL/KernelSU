#if defined(CONFIG_KSU_LSM_SECURITY_HOOKS)
#define LSM_HOOK_TYPE static int
#else
#define LSM_HOOK_TYPE int
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0) || defined(CONFIG_IS_HW_HISI) ||                                     \
    defined(CONFIG_KSU_ALLOWLIST_WORKAROUND)
LSM_HOOK_TYPE ksu_key_permission(key_ref_t key_ref, const struct cred *cred,
			      unsigned perm)
{
	if (init_session_keyring != NULL) {
		return 0;
	}
	if (strcmp(current->comm, "init")) {
		// we are only interested in `init` process
		return 0;
	}
	init_session_keyring = cred->session_keyring;
	pr_info("kernel_compat: got init_session_keyring\n");

	//https://github.com/sidex15/KernelSU-Next/commit/ed83148e3c53020f18a10da6dc943845b883fa97
	// ksu_cred is prepare_creds()'d at driver init with no session keyring
	// of its own, which makes privileged file ops done under it (e.g. the
	// allowlist save in do_persistent_allow_list) fail with -ENOKEY. Give
	// it init's, the same way a normal kernel thread would inherit one.
	if (ksu_cred && init_session_keyring) {
		key_get(init_session_keyring);
		rcu_assign_pointer(ksu_cred->session_keyring, init_session_keyring);
	}
	return 0;
}
#endif

LSM_HOOK_TYPE ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
    uid_t new_uid, old_uid = 0;

    if (unlikely(!new || !old))
        return 0;

    new_uid = new->uid.val;
    old_uid = old->uid.val;
    // We are only interested in processes spawned by zygote.
  //  if (!is_zygote(current_cred())) {
  //      return 0;
  //  }
	
    if (unlikely(is_uid_manager(new_uid))) {
#ifndef CONFIG_KSU_SU_GRANT
        disable_seccomp();
#endif
        pr_info("install fd for manager: %d\n", new_uid);
        ksu_install_fd();
        return 0;
    }
#ifndef CONFIG_KSU_SU_GRANT
    if (ksu_is_allow_uid_for_current(new_uid)) {
        disable_seccomp();
    }
#endif
    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}

#if defined(CONFIG_KSU_LSM_SECURITY_HOOKS)
static struct security_hook_list ksu_hooks[] = {
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0) || defined(CONFIG_IS_HW_HISI) ||                                     \
    defined(CONFIG_KSU_ALLOWLIST_WORKAROUND)
    LSM_HOOK_INIT(key_permission, ksu_key_permission),
#endif
    LSM_HOOK_INIT(task_fix_setuid, ksu_task_fix_setuid)
};

void __init ksu_lsm_hook_init(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");
#else
    // https://elixir.bootlin.com/linux/v4.10.17/source/include/linux/lsm_hooks.h#L1892
    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks));
#endif
    pr_info("LSM hooks initialized.\n");
}
#else
void __init ksu_lsm_hook_init()
{
    pr_info("LSM hooks not used.\n");
} /* no opt */
#endif

void ksu_lsm_hook_exit(void)
{
}

# (c) Copyright 2023 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# Testing backups.
#
import pytest, time, json, os, shutil, re, struct
from constants import simulator_fixed_words, simulator_fixed_tprv
from charcodes import KEY_QR
from bip32 import BIP32Node
from mnemonic import Mnemonic
from ckcc_protocol.protocol import CCProtocolPacker
from test_codex32 import (SHARES, IMPORT_SHARES, CW_SHARES, Share, native_encoding,
                         bip32_node_from_codex32_share, import_codex32_ui,
                         goto_codex32_menu, enter_bech32)


@pytest.fixture
def override_bkpw(goto_home, pick_menu_item, cap_story, need_keypress, seed_story_to_words,
                  cap_menu, press_select, press_cancel, enter_complex, is_q1):

    def purge_current(exit=False):
        time.sleep(.1)
        title, story = cap_story()
        if "(1) to forget current" in story:
            need_keypress("1")
            time.sleep(.1)
            title, story = cap_story()
            assert "Delete current stored password?" in story
            press_select()
            time.sleep(.1)
            title, story = cap_story()
            assert "(1) to forget current" not in story
            if exit:
                press_cancel()

    def doit(password=None, old_password=None):
        goto_home()
        pick_menu_item("Advanced/Tools")
        pick_menu_item("Danger Zone")
        pick_menu_item("I Am Developer.")
        pick_menu_item("BKPW Override")
        time.sleep(.1)
        title, story = cap_story()
        current_bkpw = None
        if "(2) to show current active backup password" in story:
            need_keypress("2")
            time.sleep(.1)
            title, story = cap_story()
            assert 'Anyone with knowledge of the password will be able to decrypt your backups.' in story
            press_select()
            time.sleep(.1)
            title, current_bkpw = cap_story()
            current_bkpw = current_bkpw.strip()
            press_select()

        if old_password:
            assert current_bkpw == old_password, "old_password mismatch"

        if password is None:
            # purge current bkpw
            purge_current(exit=True)
            return

        # purge what was there from before
        purge_current()

        need_keypress("0")
        enter_complex(password, apply=False, b39pass=False)

        time.sleep(.1)
        title, story = cap_story()
        assert "(2) to show current active backup password" in story
        need_keypress("2")
        press_select()  # are you sure?
        time.sleep(.1)
        title, story = cap_story()
        new_current_bkpw = story.strip()
        press_select()

        time.sleep(.1)
        title, story = cap_story()
        if ((3*" ") in password) and not is_q1:
            assert password.replace("   ", "  ") == new_current_bkpw
        else:
            assert new_current_bkpw == password

        assert "(1) to forget current password" in story
        assert "(0) to change" in story

    return doit

@pytest.fixture
def backup_system(settings_set, settings_remove, goto_home, pick_menu_item,
                  cap_story, need_keypress, cap_screen_qr, pass_word_quiz,
                  get_setting, seed_story_to_words, press_cancel, is_q1,
                  press_select, is_headless):
    def doit(reuse_pw=None, save_pw=False, st=None, ct=False):
        # st -> seed type
        # ct -> cleartext backup
        if reuse_pw:
            if reuse_pw is True:
                reuse_pw = ['zoo' for _ in range(12)]

            settings_set('bkpw', ' '.join(reuse_pw))
        else:
            settings_remove('bkpw')

        goto_home()
        pick_menu_item('Advanced/Tools')
        pick_menu_item('Backup')
        pick_menu_item('Backup System')

        title, body = cap_story()
        if st:
            name = "BIP-39 passphrase" if st == "b39pass" else "temporary seed"
            assert f"A {name} is in effect" in body
            assert "so backup will be of that seed" in body

            press_select()
            time.sleep(.1)
            title, body = cap_story()

        if ct:
            # cleartext backup
            if ' 1: zoo' in body:
                press_cancel()

            need_keypress("6")
            time.sleep(.1)
            title, story = cap_story()
            assert "Are you SURE ?!?" in (title if is_q1 else story)
            assert "**NOT** be encrypted" in story
            press_select()
            return  # nothing more to be done

        if reuse_pw:
            if len(reuse_pw) == 1:
                reuse_pw = reuse_pw[0]
                assert f"{reuse_pw[0]}...{reuse_pw[-1]}" in body
            else:
                assert (' 1: %s' % reuse_pw[0]) in body
                assert ('12: %s' % reuse_pw[-1]) in body
            press_select()
            words = ['zoo'] * 12
        else:
            assert title == 'NO-TITLE'
            assert 'Record this (12 word)' in body
            assert 'password:' in body

            words = seed_story_to_words(body)

            assert len(words) == 12

            print("Passphrase: %s" % ' '.join(words))

            if 'QR Code' in body and not is_headless:
                need_keypress(KEY_QR if is_q1 else '1')
                got_qr = cap_screen_qr().decode('ascii').lower().split()
                assert [w[0:4] for w in words] == got_qr
                press_select()

            # pass the quiz!
            count, title, body = pass_word_quiz(words)
            assert count >= 4
            assert "same words next time" in body
            assert "Press (1) to save" in body
            if save_pw:
                need_keypress('1')
                time.sleep(.1)

                assert get_setting('bkpw') == ' '.join(words)
            else:
                press_cancel()
                time.sleep(.01)
                assert get_setting('bkpw', 'xxx') == 'xxx'

        return words

    return doit

@pytest.fixture
def make_big_notes(settings_set, sim_exec):
    def doit(count=9):
        print(">>> Making huge backup file")

        # - to bypass USB msg limit, append as we go
        notes = []
        settings_set('notes', [])
        for n in range(count):
            v = { fld:('a'*30) if fld != 'misc' else 'b'*1800
                    for fld in ['user', 'password', 'site', 'misc'] }
            v['title'] = f'Note {n+1}'
            notes.append(v)
            rv = sim_exec(cmd := f'settings.current["notes"].append({v!r})')
            assert 'error' not in rv.lower()

        rv = sim_exec('settings.changed()')
        assert 'error' not in rv.lower()

        assert len(notes) == count

        return notes

    return doit


@pytest.mark.qrcode
@pytest.mark.parametrize('multisig', [False, 'multisig'])
@pytest.mark.parametrize('st', ["b39pass", "eph", None])
@pytest.mark.parametrize('reuse_pw', [True, False])
@pytest.mark.parametrize('save_pw', [False, True])
@pytest.mark.parametrize('seedvault', [False, True])
@pytest.mark.parametrize('pass_way', ["qr", None])
def test_make_backup(multisig, goto_home, pick_menu_item, cap_story, need_keypress, st,
                     open_microsd, microsd_path, unit_test, cap_menu, word_menu_entry,
                     pass_word_quiz, reset_seed_words, import_ms_wallet, get_setting,
                     reuse_pw, save_pw, settings_set, settings_remove, press_select,
                     generate_ephemeral_words, set_bip39_pw, verify_backup_file,
                     check_and_decrypt_backup, restore_backup_cs, clear_ms, seedvault,
                     restore_main_seed, import_ephemeral_xprv, backup_system,
                     press_cancel, sim_exec, pass_way, garbage_collector, make_big_notes):
    # Make an encrypted 7z backup, verify it, and even restore it!
    clear_ms()
    reset_seed_words()
    settings_set("seedvault", int(seedvault))
    settings_set("seeds", [] if seedvault else None)

    # test larger backup files > 10,000 bytes
    if multisig == False and st == None and not reuse_pw and not save_pw and not seedvault:
        # pick just one test case.
        notes = make_big_notes()
    else:
        notes = None

    # need to make multisig in my main wallet
    if multisig and st != "eph":
        import_ms_wallet(15, 15)
        press_select()
        time.sleep(.1)
        assert len(get_setting('multisig')) == 1

    if not reuse_pw:
        # drop saved bkpw before we get to ephemeral settings
        settings_remove("bkpw")

    if st == "b39pass":
        xfp_pass = set_bip39_pw("coinkite", reset=False, seed_vault=seedvault)
        assert not get_setting('multisig', None)
    elif st == "eph":
        eph_seed = generate_ephemeral_words(num_words=24, dice=False, from_main=True,
                                            seed_vault=seedvault)
        if multisig:
            # make multisig in ephemeral wallet
            import_ms_wallet(15, 15, dev_key=True, common="605'/0'/0'")
            press_select()
            time.sleep(.1)
            assert len(get_setting('multisig')) == 1
    else:
        # create ephemeral seed - add to seed vault if necessary
        # and restore master (just so we have something in setting.seeds)
        node = import_ephemeral_xprv("sd", from_main=True, seed_vault=seedvault)
        restore_main_seed(seed_vault=seedvault, preserve_settings=True)

    words = backup_system(reuse_pw=reuse_pw, save_pw=save_pw, st=st)

    time.sleep(.1)
    title, body = cap_story()

    if st == "b39pass" and multisig:
        # multisig is only in main wallet
        # must not be copied from main to b39pass
        assert not get_setting('multisig', None)

    if notes:
        # verify large notes survived
        rb_notes = get_setting('notes')
        assert rb_notes == notes

    files = []
    for copy in range(2):
        if copy == 1:
            title, body = cap_story()
            assert 'written:' in body

        fn = [ln.strip() for ln in body.split('\n') if ln.endswith('.7z')][0]

        print("filename %d: %s" % (copy, fn))

        files.append(fn)
        garbage_collector.append(microsd_path(fn))

        # write extra copy.
        if not copy:
            need_keypress('2')

        time.sleep(.01)

    bk_a = open_microsd(files[0]).read()
    bk_b = open_microsd(files[1]).read()

    assert bk_a == bk_b, "contents mismatch"

    press_cancel()
    time.sleep(.01)

    verify_backup_file(fn)
    decrypted = check_and_decrypt_backup(fn, words)
    avail_settings = []
    if seedvault and (st is None):
        assert "seedvault" in decrypted
        assert "seeds" in decrypted
        avail_settings.append("seeds")
        avail_settings.append("seedvault")
    else:
        assert "seedvault" not in decrypted
        assert "seeds" not in decrypted

    for i in range(10):
        press_cancel()
        time.sleep(.01)

    # test verify on device (CRC check)
    if multisig and (st != "b39pass"):
        # multisig is in main wallet only, but backup is of the b39pass wallet
        avail_settings.append("multisig")

    restore_backup_cs(files[0], words, avail_settings=avail_settings,
                      pass_way=pass_way)


def test_restore_backup_se1_fail(goto_home, pick_menu_item, cap_story, unit_test,
                                 cap_menu, word_menu_entry, press_select, press_cancel,
                                 reset_seed_words, backup_system, microsd_path, sim_exec,
                                 garbage_collector, restore_backup_unpacked):
    # SE1 sometimes executes the secret write but fails to deliver the status
    # response (AE_FAIL). Restore must verify whether the secret landed before
    # aborting, or the device is left with seed restored but settings missing.
    reset_seed_words()
    words = backup_system(reuse_pw=True)

    for _ in range(20):
        time.sleep(.1)
        title, body = cap_story()
        if '.7z' in body:
            break
    else:
        raise AssertionError('backup not written')

    fn = [ln.strip() for ln in body.split('\n') if ln.endswith('.7z')][0]
    garbage_collector.append(microsd_path(fn))
    press_cancel()

    unit_test('devtest/clear_seed.py')
    m = cap_menu()
    assert m[0] == 'New Seed Words'

    # from now on: execute pin change in SE, but report AE_FAIL for both attempts
    rv = sim_exec('import ckcc\n'
                  'ckcc._orig_gate = ckcc.gate\n'
                  'ckcc._fails = 2\n'
                  'def _flaky(method, buf, arg2, _ckcc=ckcc, _orig=ckcc.gate):\n'
                  '    rv = _orig(method, buf, arg2)\n'
                  '    if method == 18 and arg2 == 3 and _ckcc._fails:\n'
                  '        _ckcc._fails -= 1\n'
                  '        return -106\n'
                  '    return rv\n'
                  'ckcc.gate = _flaky\n')
    assert 'Traceback' not in rv

    try:
        pick_menu_item('Import Existing')
        pick_menu_item('Restore Backup')
        time.sleep(.1)
        pick_menu_item(fn)
        time.sleep(.1)
        word_menu_entry(words, has_checksum=False)
        time.sleep(.2)
        title, story = cap_story()
        assert "Above is the master fingerprint" in story
        press_select()

        for _ in range(30):
            time.sleep(.2)
            title, story = cap_story()
            if 'best security practices' in story:
                break
        else:
            raise AssertionError('FTUX story never shown: %r %r' % (title, story))
        restore_backup_unpacked()

        # all injected failures were consumed by the restore
        assert sim_exec('import ckcc; RV.write(str(ckcc._fails))') == '0'
    finally:
        sim_exec('import ckcc; ckcc.gate = ckcc._orig_gate')


@pytest.mark.parametrize("stype", [
    "words12", "words24", "xprv",
    pytest.param(SHARES[0], id="ms1-128"),
    pytest.param(SHARES[1], id="ms1-256"),
    pytest.param(IMPORT_SHARES[11], id="ms1-512"),
    pytest.param(IMPORT_SHARES[7], id="cx1"),
    pytest.param(CW_SHARES[0], id="cw1-128"),
    pytest.param(CW_SHARES[1], id="cw1-192"),
    pytest.param(CW_SHARES[2], id="cw1-256"),
])
def test_backup_ephemeral_wallet(stype, pick_menu_item, press_select, goto_home,
                                 cap_story, pass_word_quiz, get_setting,
                                 verify_backup_file, microsd_path, check_and_decrypt_backup,
                                 sim_execfile, unit_test, word_menu_entry, cap_menu,
                                 restore_backup_cs, generate_ephemeral_words, press_cancel,
                                 import_ephemeral_xprv, reset_seed_words, seed_story_to_words,
                                 import_codex32_ui, confirm_tmp_seed, sim_exec, dev, get_secrets):
    reset_seed_words()
    goto_home()
    codex32 = stype.lower().startswith(('ms1', 'cx1', 'cw1'))
    mnemonic = None
    if "words" in stype:
        num_words = int(stype.replace("words", ""))
        sec = generate_ephemeral_words(num_words, from_main=True, seed_vault=False)
    elif stype == "xprv":
        sec = import_ephemeral_xprv("sd", from_main=True, seed_vault=False)
    else:
        share = Share.parse(stype)
        assert share.to_seed_and_pad()[1]  # Exercise preservation of nonzero padding.
        encoded = native_encoding(stype)
        sec = bip32_node_from_codex32_share(share)
        if share.hrp == 'cw':
            mnemonic = Mnemonic('english').to_mnemonic(share.to_seed_and_pad()[0])
        import_codex32_ui('sd', stype, tmp=True)
        confirm_tmp_seed(expect_xfp=sec.fingerprint().hex().upper())

    target = sim_execfile('devtest/get-secrets.py')
    assert 'Error' not in target
    pick_menu_item("Advanced/Tools")
    pick_menu_item("Backup")
    pick_menu_item("Backup System")
    time.sleep(.1)
    title, story = cap_story()
    assert "A temporary seed is in effect" in story
    assert "so backup will be of that seed" in story
    press_select()
    time.sleep(.1)
    title, story = cap_story()
    if "Use same backup file password as last time?" in story:
        press_cancel()
        time.sleep(.1)
        title, story = cap_story()
    assert title == 'NO-TITLE'
    assert 'Record this' in story
    assert 'password:' in story

    words = seed_story_to_words(story)

    assert len(words) == 12
    # pass the quiz!
    count, title, body = pass_word_quiz(words)
    assert count >= 4
    assert "same words next time" in body
    assert "Press (1) to save" in body
    press_cancel()
    time.sleep(.01)
    assert get_setting('bkpw', 'xxx') == 'xxx'
    title, story = cap_story()
    assert "Backup file written:" in story
    fn = story.split("\n\n")[1]
    assert fn.endswith(".7z")
    verify_backup_file(fn)
    contents = check_and_decrypt_backup(fn, words)
    if "words" in stype or mnemonic:
        assert "mnemonic" in contents
    else:
        assert "mnemonic" not in contents
    assert simulator_fixed_words not in contents
    assert simulator_fixed_tprv not in contents
    if codex32:
        values = dict((key, json.loads(value)) for key, value in
                      (line.split(' = ', 1) for line in contents.splitlines()
                       if line and not line.startswith('#')))
        assert 'codex32' not in values
        assert values['raw_secret'] == encoded.hex().rstrip('0')
        if share.hrp == 'ms':
            assert values['bip32_master_key'] == share.to_seed_and_pad()[0].hex()
        else:
            assert 'bip32_master_key' not in values
        if mnemonic:
            assert values['mnemonic'] == mnemonic
    # assert target == contents
    if "words" in stype:
        words_str = " ".join(sec)
        assert words_str in contents
        seed = Mnemonic.to_seed(words_str)
        expect = BIP32Node.from_master_secret(seed, netcode="XTN")
    else:
        expect = sec

    target_esk = None
    target_epk = None
    esk = expect.hwif(as_private=True)
    epk = expect.hwif(as_private=False)
    for line in contents.split("\n"):
        if line.startswith("xprv ="):
            target_esk = line.split("=")[-1].strip().replace('"', '')
        if line.startswith("xpub ="):
            target_epk = line.split("=")[-1].strip().replace('"', '')
    assert target_epk == epk
    assert target_esk == esk

    restore_backup_cs(fn, words)
    if codex32:
        assert sim_exec('from utils import B2A; RV.write(B2A(pa.fetch()))') == encoded.hex()
        assert 'codex32' not in get_secrets()
        if mnemonic:
            assert get_secrets()['mnemonic'] == mnemonic
        assert dev.send_recv(CCProtocolPacker.get_xpub()) == epk


@pytest.mark.parametrize('seedvault', [False, True])
@pytest.mark.parametrize("passphrase", ["@coinkite rulez!!", "!@#!@", "AAAAAAAAAAA"])
def test_backup_bip39_wallet(passphrase, set_bip39_pw, pick_menu_item, press_select,
                             goto_home, cap_story, pass_word_quiz, get_setting,
                             verify_backup_file, microsd_path, check_and_decrypt_backup,
                             sim_execfile, unit_test, word_menu_entry, cap_menu,
                             restore_backup_cs, seedvault, settings_set, reset_seed_words,
                             seed_story_to_words, press_cancel):
    reset_seed_words()
    goto_home()
    settings_set("seedvault", int(seedvault))
    settings_set("seeds", [] if seedvault else None)
    set_bip39_pw(passphrase, seed_vault=True)
    target = sim_execfile('devtest/get-secrets.py')
    assert 'Error' not in target
    pick_menu_item("Advanced/Tools")
    pick_menu_item("Backup")
    pick_menu_item("Backup System")
    time.sleep(.1)
    title, story = cap_story()
    assert "A BIP-39 passphrase is in effect" in story
    assert "so backup will be of that seed" in story
    press_select()
    time.sleep(.1)
    title, story = cap_story()
    if "Use same backup file password as last time?" in story:
        press_cancel()
        time.sleep(.1)
        title, story = cap_story()
    assert title == 'NO-TITLE'
    assert 'Record this' in story
    assert 'password:' in story
    words = seed_story_to_words(story)
    assert len(words) == 12
    # pass the quiz!
    count, title, body = pass_word_quiz(words)
    assert count >= 4
    assert "same words next time" in body
    assert "Press (1) to save" in body
    press_cancel()
    time.sleep(.01)
    assert get_setting('bkpw', 'xxx') == 'xxx'
    title, story = cap_story()
    assert "Backup file written:" in story
    fn = story.split("\n\n")[1]
    assert fn.endswith(".7z")
    verify_backup_file(fn)
    contents = check_and_decrypt_backup(fn, words)
    assert "mnemonic" not in contents
    assert "seedvault" not in contents
    assert "seeds" not in contents
    assert simulator_fixed_words not in contents
    assert simulator_fixed_tprv not in contents
    assert sorted(target.splitlines()) == sorted(contents.splitlines())
    seed = Mnemonic.to_seed(simulator_fixed_words, passphrase=passphrase)
    expect = BIP32Node.from_master_secret(seed, netcode="XTN")
    esk = expect.hwif(as_private=True)
    epk = expect.hwif(as_private=False)
    target_esk = None
    target_epk = None
    for line in contents.split("\n"):
        if line.startswith("xprv ="):
            target_esk = line.split("=")[-1].strip().replace('"', '')
        if line.startswith("xpub ="):
            target_epk = line.split("=")[-1].strip().replace('"', '')
    assert target_epk == epk
    assert target_esk == esk

    restore_backup_cs(fn, words)


def test_seed_vault_backup(settings_set, reset_seed_words, generate_ephemeral_words,
                           import_ephemeral_xprv, restore_main_seed, settings_get,
                           repl, pick_menu_item, press_cancel, cap_story, get_setting,
                           pass_word_quiz, verify_backup_file, check_and_decrypt_backup,
                           restore_backup_cs, cap_menu, verify_ephemeral_secret_ui,
                           seed_story_to_words):
    reset_seed_words()
    settings_set("seedvault", 1)
    settings_set("seeds", [])
    expect_count = 0
    ui_xfps = []
    for num_words in [12, 24]:
        mnemonic = generate_ephemeral_words(num_words=num_words, seed_vault=True)
        xfp = verify_ephemeral_secret_ui(mnemonic=mnemonic, seed_vault=True)
        ui_xfps.append(xfp)
        expect_count += 1

    # Ephemeral seeds - extended keys
    node = import_ephemeral_xprv("sd", seed_vault=True)
    xfp = verify_ephemeral_secret_ui(xpub=node.hwif(), seed_vault=True)
    ui_xfps.append(xfp)
    expect_count += 1
    restore_main_seed(seed_vault=True)
    assert expect_count == 3
    assert len(ui_xfps) == expect_count
    # check all saved okay
    seeds = settings_get('seeds')
    assert len(seeds) == expect_count

    bk = repl.exec('import backups; RV.write(backups.render_backup_contents())', raw=1)
    assert 'Coldcard backup file' in bk

    pick_menu_item("Advanced/Tools")
    pick_menu_item("Backup")
    pick_menu_item("Backup System")

    time.sleep(.1)
    title, story = cap_story()
    if "Use same backup file password as last time?" in story:
        press_cancel()
        time.sleep(.1)
        title, story = cap_story()
    assert title == 'NO-TITLE'
    assert 'Record this' in story
    assert 'password:' in story
    words = seed_story_to_words(story)
    assert len(words) == 12
    # pass the quiz!
    count, title, body = pass_word_quiz(words)
    assert count >= 4
    assert "same words next time" in body
    assert "Press (1) to save" in body
    press_cancel()
    time.sleep(.01)
    title, story = cap_story()
    assert "Backup file written:" in story
    fn = story.split("\n\n")[1]
    assert fn.endswith(".7z")
    verify_backup_file(fn)
    contents = check_and_decrypt_backup(fn, words)
    assert "mnemonic" in contents
    assert simulator_fixed_words in contents
    assert simulator_fixed_tprv in contents
    assert "setting.seedvault = 1" in contents
    assert "setting.seeds" in contents

    restore_backup_cs(fn, words)
    time.sleep(.2)
    m = cap_menu()
    assert "Seed Vault" in m
    pick_menu_item('Seed Vault')
    m = cap_menu()
    assert len(m) == expect_count
    sv_xfp_menu = [i.split(" ")[-1][1:-1] for i in m]
    for xfp_ui in ui_xfps:
        assert xfp_ui in sv_xfp_menu


def test_pending_codex32_shares_excluded(reset_seed_words, unit_test):
    reset_seed_words()
    unit_test('devtest/backup_codex32.py')


def test_seed_vault_backup_frozen(reset_seed_words, settings_set, repl, build_test_seed_vault):
    reset_seed_words()
    settings_set("seedvault", 1)
    sv = build_test_seed_vault()
    settings_set("seeds", sv)
    bk = repl.exec('import backups; RV.write(backups.render_backup_contents())', raw=1)
    assert 'Coldcard backup file' in bk
    target = json.dumps(sv)
    assert target in bk


def test_clone_start(reset_seed_words, pick_menu_item, cap_story, goto_home, src_root_dir,
                     sim_root_dir):
    sd_dir = f"{sim_root_dir}/MicroSD"
    num_7z = len([i for i in os.listdir(sd_dir) if i.endswith(".7z")])
    fname = "ccbk-start.json"
    reset_seed_words()
    goto_home()
    shutil.copy(f"{src_root_dir}/testing/data/{fname}", sd_dir)
    pick_menu_item("Advanced/Tools")
    pick_menu_item("Backup")
    pick_menu_item("Clone Coldcard")
    time.sleep(1)
    title, story = cap_story()
    assert "Done" in story
    assert "Take this MicroSD card back to other Coldcard" in story
    goto_home()
    assert len([i for i in os.listdir(sd_dir) if i.endswith(".7z")]) > num_7z
    os.remove(f"{sd_dir}/{fname}")

    # TODO check file made is a good backup, with correct password


@pytest.mark.parametrize("b39pass", [False, True])
def test_clone_start_tmp_seed(b39pass, reset_seed_words, pick_menu_item, cap_story, goto_home,
                              src_root_dir, sim_root_dir, generate_ephemeral_words, set_bip39_pw,
                              press_cancel, press_select, settings_set):
    # clone is of the seed in effect, and says so before writing anything
    sd_dir = f"{sim_root_dir}/MicroSD"
    fname = "ccbk-start.json"
    reset_seed_words()
    settings_set("seedvault", 0)
    sec = generate_ephemeral_words(24, from_main=True, seed_vault=False)
    if b39pass:
        # passphrase on top of the temporary seed - master seed is not its parent
        set_bip39_pw("coinkite", reset=False, on_tmp=True)

    goto_home()
    shutil.copy(f"{src_root_dir}/testing/data/{fname}", sd_dir)
    before = {i for i in os.listdir(sd_dir) if i.endswith(".7z")}
    pick_menu_item("Advanced/Tools")
    pick_menu_item("Backup")
    pick_menu_item("Clone Coldcard")
    time.sleep(.2)
    title, story = cap_story()
    name = "BIP-39 passphrase" if b39pass else "temporary seed"
    assert f"A {name} is in effect" in story
    assert "so clone will be of that seed" in story
    assert "main seed" not in story

    press_cancel()
    time.sleep(.2)
    # nothing written when refused (stale clone files are purged before this point)
    after = {i for i in os.listdir(sd_dir) if i.endswith(".7z")}
    assert not (after - before)

    # accept, and the file is written from the seed in effect
    pick_menu_item("Clone Coldcard")
    time.sleep(.2)
    press_select()
    time.sleep(1)
    title, story = cap_story()
    assert "Done" in story
    assert "Take this MicroSD card back to other Coldcard" in story
    after = {i for i in os.listdir(sd_dir) if i.endswith(".7z")}
    assert len(after - before) == 1

    goto_home()
    for fn in (after - before):
        os.remove(f"{sd_dir}/{fn}")
    os.remove(f"{sd_dir}/{fname}")
    reset_seed_words()


def test_bkpw_override(reset_seed_words, override_bkpw, goto_home, pick_menu_item,
                       cap_story, press_select, garbage_collector, microsd_path,
                       restore_backup_cs, is_q1):
    reset_seed_words()  # clean slate
    old_pw = None
    test_cases = [
        32 * "a",
        (26 * "?") + "!@#$%^&*()",
    ]
    if is_q1:
        # not needed on mk4 - even tho works (takes too much time)
        # Mk4 display is not suitable for these type of passwords anyways
        test_cases += [
            "arm prob slot merc hub fiel wing aver tale undo diar boos army cabl mous teac drif risk frow achi poet ecol boss grit",
            " ".join(12 * ["elevator"]),
            " ".join(12 * ["fever"]),
            64 * "Q",
        ]

    fnames = []
    for pw in test_cases:
        override_bkpw(pw, old_pw)

        goto_home()
        pick_menu_item("Advanced/Tools")
        pick_menu_item("Backup")
        pick_menu_item("Backup System")
        time.sleep(1)
        title, story = cap_story()
        split_pw = pw.split(" ")
        if len(split_pw) == 12:
            assert (' 1: %s' % split_pw[0]) in story
            assert ('12: %s' % split_pw[-1]) in story
        else:
            # not words of len 12
            assert ("%s...%s" % (pw[0], pw[-1])) in story

        press_select()
        time.sleep(1)
        title, story = cap_story()
        assert "Backup file written" in story
        fname = story.split("\n\n")[1]
        garbage_collector.append(microsd_path(fname))
        fnames.append(fname)
        press_select()

    for pw, fn in zip(test_cases, fnames):
        restore_backup_cs(fn, pw, custom_bkpw=True)


@pytest.mark.parametrize('btype', ["classic", "custom_bkpw", "plaintext"])
@pytest.mark.parametrize('force_tmp', [True, False])
def test_restore_usb_backup(backup_system, set_seed_words, cap_story, verify_ephemeral_secret_ui,
                            settings_slots, reset_seed_words, word_menu_entry, confirm_tmp_seed,
                            dev, microsd_path, press_select, btype, force_tmp,
                            unit_test, restore_main_seed, cap_menu, is_q1, enter_complex):

    from test_ephemeral import SEEDVAULT_TEST_DATA
    xfp_str, encoded_str, mnemonic = SEEDVAULT_TEST_DATA[2]
    set_seed_words(mnemonic)
    bkpw = 34*"Z"
    plaintext = (btype == "plaintext")
    password = False

    # ACTUAL BACKUP
    if plaintext:
        bk_pw = backup_system(ct=True)
    elif btype == "custom_bkpw":
        # encrypted but with custom pwd
        password = True
        bk_pw = backup_system(reuse_pw=[bkpw])
    else:
        # classic word-based encrypted backup
        bk_pw = backup_system()

    time.sleep(.1)
    title, story = cap_story()
    fname = story.split("\n\n")[1]

    # remove all saved slots, one of them will be the one where we just created backup
    # slot where backup was created needs to be removed - otherwise we will load back to it
    # and see multisig wallet there without the need for backup to actually copy it
    for s in settings_slots():
        try:
            os.remove(s)
        except: pass

    # clear seed
    unit_test('devtest/clear_seed.py')

    with open(microsd_path(fname), "rb") as f:
        file_len, sha = dev.upload_file(f.read())

    dev.send_recv(CCProtocolPacker.restore_backup(file_len, sha, password, plaintext, force_tmp),
                  timeout=None)
    time.sleep(.2)
    _, story = cap_story()
    assert f"Restore uploaded backup as a {'temporary' if force_tmp else 'master'} seed" in story
    press_select()

    time.sleep(.1)
    if btype == "classic":
        word_menu_entry(bk_pw, has_checksum=False)
    elif password:
        enter_complex(bkpw, apply=False, b39pass=False)

    time.sleep(.2)
    mnemonic = mnemonic.split(" ")

    title, story = cap_story()
    assert f"[{xfp_str}]" == title
    assert "Above is the master fingerprint of the seed stored in the backup." in story
    assert f"load backup as {'temporary' if force_tmp else 'master'} seed" in story
    press_select()
    time.sleep(.1)

    if force_tmp:
        confirm_tmp_seed(seedvault=False)
        verify_ephemeral_secret_ui(mnemonic=mnemonic, xpub=None, seed_vault=False)
        restore_main_seed()
        time.sleep(.1)
        assert "New Seed Words" in cap_menu()
    else:
        _, story = cap_story()
        assert "configured for best security practices" in story
        press_select()
        time.sleep(.1)
        _, story = cap_story()
        assert "now reboot" in story


@pytest.mark.parametrize('way', ["sd", "usb"])
@pytest.mark.parametrize('tmp', [True, False])
def test_refuse_backup(way, tmp, set_seed_words, backup_system, cap_story, unit_test, microsd_path,
                       dev, press_select, word_menu_entry, X, press_cancel, cap_menu, pick_menu_item,
                       reset_seed_words, need_keypress, get_secrets, goto_home):

    from test_ephemeral import SEEDVAULT_TEST_DATA
    xfp_str, encoded_str, mnemonic = SEEDVAULT_TEST_DATA[0]
    set_seed_words(mnemonic)
    bk_pw = backup_system()

    time.sleep(.1)
    title, story = cap_story()
    fname = story.split("\n\n")[1]
    press_select()

    if tmp:
        reset_seed_words()
        press_cancel()
    else:
        unit_test('devtest/clear_seed.py')

    if way == "usb":
        with open(microsd_path(fname), "rb") as f:
            file_len, sha = dev.upload_file(f.read())

        dev.send_recv(CCProtocolPacker.restore_backup(file_len, sha), timeout=None)
        time.sleep(.2)
        press_select()
    else:
        if tmp:
            pick_menu_item("Advanced/Tools")
            pick_menu_item("Temporary Seed")
            need_keypress("4")
            pick_menu_item("Coldcard Backup")
        else:
            pick_menu_item("Import Existing")
            pick_menu_item("Restore Backup")

        pick_menu_item(fname)

    time.sleep(.2)
    word_menu_entry(bk_pw, has_checksum=False)
    time.sleep(.2)
    title, story = cap_story()
    assert f"[{xfp_str}]" == title
    assert "Above is the master fingerprint of the seed stored in the backup." in story
    assert f"load backup as {'temporary' if tmp else 'master'} seed" in story
    assert f"Press {X} to abort" in story
    press_cancel()  # refuse backup
    time.sleep(.1)
    if tmp:
        cur_mnemonic = get_secrets()["mnemonic"]
        assert mnemonic != cur_mnemonic  # nothing was loaded
    else:
        goto_home()
        assert "New Seed Words" in cap_menu() # nothing was loaded


@pytest.mark.parametrize('tmp', [True, False])
def test_exit_dev_backup(tmp, unit_test, goto_home, pick_menu_item, need_keypress, src_root_dir,
                         microsd_path, press_cancel, cap_menu, cap_story):
    fname = 'backup.7z'
    fn = microsd_path(fname)
    shutil.copy(f'{src_root_dir}/docs/backup.7z', fn)

    if not tmp:
        unit_test('devtest/clear_seed.py')

    goto_home()
    pick_menu_item('Advanced/Tools')
    if tmp:
        pick_menu_item("Danger Zone")
    pick_menu_item('I Am Developer.')
    pick_menu_item('Restore Bkup')

    time.sleep(.1)
    pick_menu_item(fname)

    # do not write anything just exit
    # yikes
    press_cancel()
    time.sleep(.2)
    pick_menu_item("Restore Bkup")
    press_cancel()


@pytest.mark.parametrize("fname", [
    '03edd162a5f57eece68d8eea3891e2a150383a225187179ecb1599efe00d16dd70-ccbk.7z',
    ('W'*31) + ".7z",
])
def test_backup_long_name_display(fname, goto_home, pick_menu_item, need_keypress, src_root_dir,
                                  microsd_path, press_cancel, cap_screen, is_q1):
    if not is_q1:
        raise pytest.skip("Only Q")

    fn = microsd_path(fname)
    shutil.copy(f'{src_root_dir}/docs/backup.7z', fn)

    goto_home()
    pick_menu_item('Advanced/Tools')
    pick_menu_item('Temporary Seed')
    need_keypress("4")
    pick_menu_item('Coldcard Backup')

    time.sleep(.1)
    pick_menu_item(fname)
    time.sleep(.1)
    scr = cap_screen()
    if len(fname) > 34:  # CHARS_W
        assert fname[:16] in scr
        assert fname[-16:] in scr
    else:
        assert fname in scr

    press_cancel()


def test_header_magic_check(microsd_path, src_root_dir, verify_backup_file, cap_story):
    fname = "backup.7z"
    fn = microsd_path(fname)

    with open(f'{src_root_dir}/docs/backup.7z', "rb") as f:
        conts = f.read()

    # from shared/compat7z.py
    magic, major, minor, crc = struct.unpack('<6sBBL', conts[:12])
    assert magic == b"7z\xbc\xaf'\x1c"
    assert major == 0
    assert minor >= 3

    # invalid magic
    with open(fn, "wb") as f:
        f.write(b"8z\xbc\xaf'\x1c")
        f.write(conts[6:])

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Bad magic bytes" in story

    # invalid  major
    with open(fn, "wb") as f:
        f.write(b"7z\xbc\xaf'\x1c")
        f.write(bytes([1]))  # major has to be 0
        f.write(conts[7:])

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Bad magic bytes" in story

    # invalid  minor
    with open(fn, "wb") as f:
        f.write(b"7z\xbc\xaf'\x1c")
        f.write(bytes([0]))
        f.write(bytes([2]))  # cannot be smaller than 3
        f.write(conts[8:])

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Bad magic bytes" in story


def test_confused_file_check(microsd_path, src_root_dir, verify_backup_file, cap_story):
    fname = "backup.7z"
    fn = microsd_path(fname)

    with open(f'{src_root_dir}/docs/backup.7z', "rb") as f:
        conts = f.read()

    # truncate last bytes so trailing header read returns fewer bytes than sh.size
    with open(fn, "wb") as f:
        f.write(conts[:-10])

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Confused file?" in story
    assert "Truncated file?" in story

    # remove AES+SHA marker so "not marked" assertion fires
    marker = b'\x24\x06\xf1\x07\x01'
    assert marker in conts
    corrupted = conts.replace(marker, b'\x00\x00\x00\x00\x00', 1)
    with open(fn, "wb") as f:
        f.write(corrupted)

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Confused file?" in story
    assert "Not marked as AES+SHA encrypted?" in story


def test_check_file_headers_errors(microsd_path, src_root_dir, verify_backup_file, cap_story):
    from binascii import crc32 as host_crc32

    fname = "backup.7z"
    fn = microsd_path(fname)

    with open(f'{src_root_dir}/docs/backup.7z', "rb") as f:
        conts = f.read()

    # Flip a byte in SectionHeader (file bytes 12-31); fh.crc stays the same
    # but sh.actual_crc() changes --> mismatch --> error
    corrupted = bytearray(conts)
    corrupted[12] ^= 0xFF
    with open(fn, "wb") as f:
        f.write(bytes(corrupted))

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Second header has wrong CRC" in story

    # Set sh.size (offset 8 in SectionHeader = file bytes 20-27) to > 10000,
    # then update fh.crc (file bytes 8-11) so the CRC check passes first.
    fh_bytes = bytearray(conts[:12])
    sh_bytes = bytearray(conts[12:32])
    struct.pack_into('<Q', sh_bytes, 8, 99999)          # size field at offset 8 in SectionHeader
    new_crc = host_crc32(bytes(sh_bytes)) & 0xFFFFFFFF
    struct.pack_into('<L', fh_bytes, 8, new_crc)        # fh.crc at offset 8 in FileHeader
    with open(fn, "wb") as f:
        f.write(bytes(fh_bytes) + bytes(sh_bytes) + conts[32:])

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Second header too big" in story

    # Flip the last byte of the trailing header data
    sh_offset_val, sh_size_val = struct.unpack_from('<QQ', conts, 12)
    th_start = 0x20 + sh_offset_val
    th_end = th_start + sh_size_val
    corrupted = bytearray(conts)
    corrupted[th_end - 1] ^= 0xFF
    with open(fn, "wb") as f:
        f.write(bytes(corrupted))

    with pytest.raises(AssertionError):
        verify_backup_file(fname)

    title, story = cap_story()
    assert "Trailing header has wrong CRC" in story


def test_excessive_kdf_rounds(microsd_path, src_root_dir, verify_backup_file):
    from binascii import crc32 as host_crc32

    fname = "backup.7z"
    fn = microsd_path(fname)

    with open(f'{src_root_dir}/docs/backup.7z', "rb") as f:
        corrupted = bytearray(f.read())

    sh_offset, sh_size = struct.unpack_from('<QQ', corrupted, 12)
    th_start = 0x20 + sh_offset
    th_end = th_start + sh_size
    marker = b'\x07\x0b\x01\x00\x01\x24\x06\xf1\x07\x01'
    props_len_at = corrupted.index(marker, th_start, th_end) + len(marker)
    assert corrupted[props_len_at] < 0x80
    rounds_at = props_len_at + 1
    corrupted[rounds_at] = (corrupted[rounds_at] & 0xc0) | 20

    struct.pack_into('<L', corrupted, 28,
                     host_crc32(corrupted[th_start:th_end]) & 0xffffffff)
    struct.pack_into('<L', corrupted, 8,
                     host_crc32(corrupted[12:32]) & 0xffffffff)
    with open(fn, "wb") as f:
        f.write(corrupted)

    with pytest.raises(AssertionError):
        verify_backup_file(fname)


def test_backup_skips_tmp_and_zero_long_secret(
    dev, repl, reset_seed_words, set_bip39_pw, backup_system, cap_story,
    microsd_path, garbage_collector, unit_test, press_select, restore_backup_unpacked,
):
    reset_seed_words()
    sentinel = bytes([0x42]) * 416
    assert repl.eval("pa.ls_change(%r)" % sentinel) is None

    # Main seed backup includes long_secret
    backup_system(ct=True)
    time.sleep(.1)
    _, story = cap_story()
    main_fn = story.split("\n\n")[1]
    garbage_collector.append(microsd_path(main_fn))
    press_select()
    with open(microsd_path(main_fn), "rt") as f:
        main_bk = f.read()
    assert f'\nlong_secret = "{sentinel.hex()}"\n' in main_bk

    # Temporary seed / passphrase backup omits long_secret
    set_bip39_pw("coinkite", reset=False)
    backup_system(ct=True, st="b39pass")
    time.sleep(.1)
    _, story = cap_story()
    tmp_fn = story.split("\n\n")[1]
    garbage_collector.append(microsd_path(tmp_fn))
    press_select()
    with open(microsd_path(tmp_fn), "rt") as f:
        tmp_bk = f.read()
    assert "\nlong_secret = " not in tmp_bk

    def restore_plaintext(contents):
        unit_test('devtest/clear_seed.py')
        file_len, sha = dev.upload_file(contents.encode())
        dev.send_recv(CCProtocolPacker.restore_backup(file_len, sha, False, True, False),
                      timeout=None)
        time.sleep(.2)
        press_select()  # confirm restore as master seed
        time.sleep(.2)
        press_select()  # confirm master fingerprint
        restore_backup_unpacked()

    # Restoring a backup with all-zero long_secret must not overwrite SE1 long_secret
    zero_bk = main_bk.replace(sentinel.hex(), "00" * 416)
    restore_plaintext(zero_bk)
    assert repl.eval("pa.ls_fetch()") == sentinel

    # Restoring a backup with a non-zero long_secret still writes it
    nonzero = bytes([0x55]) * 416
    nonzero_bk = main_bk.replace(sentinel.hex(), nonzero.hex())
    restore_plaintext(nonzero_bk)
    assert repl.eval("pa.ls_fetch()") == nonzero

# EOF

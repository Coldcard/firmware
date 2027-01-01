# (c) Copyright 2020 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# test Seed XOR features
#

import pytest, time, itertools, random, hashlib
from mnemonic import Mnemonic
from constants import simulator_fixed_words
from xor import prepare_test_pairs, xor
from bip32 import BIP32Node
from helpers import hedge_mask
from charcodes import KEY_QR, KEY_RIGHT, KEY_DOWN

wordlist = Mnemonic('english').wordlist

# 24 words
zero32 = ' '.join('abandon' for _ in range(23)) + ' art'
ones32 = ' '.join('zoo' for _ in range(23)) + ' vote'

# 18 words
zero24 = ' '.join('abandon' for _ in range(17)) + ' agent'
ones24 = ' '.join('zoo' for _ in range(17)) + ' when'

# 12 words
zero16 = ' '.join('abandon' for _ in range(11)) + ' about'
ones16 = ' '.join('zoo' for _ in range(11)) + ' wrong'

zeros = {
    24: zero32,
    18: zero24,
    12: zero16
}

ones = {
    24: ones32,
    18: ones24,
    12: ones16
}

proper = {
    12: "captain appear kiss tent proof consider garlic innocent expire pitch before trap",
    18: ("pumpkin fade era cushion sign bundle relax pink canal improve filter essay "
         "over across fatigue leaf police hello"),
    24: simulator_fixed_words
}

def random_test_cases():
    comb = sorted(itertools.product([2, 3, 4],      # number of parts
                                    [12, 18, 24]))  # mnemonic length
    return [(c, None) for c in comb]

@pytest.fixture
def restore_seed_xor(set_seed_words, goto_home, pick_menu_item, cap_story,
                     choose_by_word_length, need_keypress, get_secrets,
                     word_menu_entry, verify_ephemeral_secret_ui,
                     confirm_tmp_seed, seed_vault_enable, press_select,
                     scan_a_qr, is_q1, cap_screen_qr, cap_screen, OK):
    def doit(parts, expect, incl_self=False, save_to_vault=None,
             is_master_tmp_fail=False, way=None):
        if expect is None:
            parts, expect = prepare_test_pairs(*parts)

        num_words = len(expect.split())

        if incl_self is True:
            set_seed_words(parts[0])
        elif incl_self is False:
            set_seed_words(proper[num_words])

        if save_to_vault is None:
            save_to_vault = random.getrandbits(1)

        seed_vault_enable(save_to_vault)
        time.sleep(.2)

        pick_menu_item('Advanced/Tools')
        pick_menu_item('Danger Zone')
        pick_menu_item('Seed Functions')
        pick_menu_item('Seed XOR')
        pick_menu_item('Restore Seed XOR')
        time.sleep(.01)
        title, body = cap_story()

        assert 'all the parts' in body
        assert f"Press {OK} for 24 words" in body
        assert "press (1)" in body
        assert "press (2)" in body

        choose_by_word_length(num_words)
        time.sleep(0.01)

        title, body = cap_story()
        assert 'you have a seed already' in body
        if incl_self:
            assert '(1) to include this Coldcard' in body
            need_keypress('1')
        else:
            press_select()

        time.sleep(.1)
        title, body = cap_story()
        if "Seed Vault" in body:
            press_select()

        wordlist = Mnemonic('english').wordlist
        for n, part in enumerate(parts):
            if n == 0 and incl_self:
                continue

            time.sleep(.1)
            scr = cap_screen()
            what = chr(65+n)
            if is_q1:
                assert f"Part {what}" in scr
            else:
                assert what in scr

            if way and "qr" in way:
                assert is_q1
                need_keypress(KEY_QR)
                time.sleep(.1)
                if way == "seedqr":
                    qr = ''.join('%04d' % wordlist.index(w) for w in part.split())
                else:
                    qr = ' '.join(w[:4] for w in part.split())
                scan_a_qr(qr)
                for _ in range(20):
                    scr = cap_screen()
                    if 'Valid words' in scr:
                        break
                    time.sleep(.1)
                press_select()
            else:
                word_menu_entry(part.split())

            time.sleep(.1)
            title, body = cap_story()
            assert f"You've entered {n + 1} parts so far" in body
            if n+1 > 1:
                assert "Or (2) if done" in body
            else:
                assert "Or (2)" not in body

            if n != len(parts) - 1:
                need_keypress('1')
            else:
                # correct anticipated checksum word
                chk_word = expect.split()[-1]
                assert f"{num_words}: {chk_word}" in body
                if expect == zeros[num_words]:
                    assert 'ZERO WARNING' in body

                if is_q1:
                    need_keypress(KEY_QR)
                    qr = cap_screen_qr().decode('ascii')
                    parts = [qr[pos:pos + 4] for pos in range(0, len(qr), 4)]
                    assert [wordlist[int(n)] for n in parts] == expect.split()
                    press_select()

        need_keypress('2')
        try:
            confirm_tmp_seed(seedvault=save_to_vault)
        except AssertionError as e:
            if is_master_tmp_fail:
                assert "Cannot use master seed as temporary" in str(e)
                return
            else:
                raise

        verify_ephemeral_secret_ui(mnemonic=expect.split(" "),
                                   seed_vault=save_to_vault)
        assert get_secrets()['mnemonic'] == expect

    return doit

@pytest.mark.parametrize('way', ["qr", "seedqr", "classic"])
@pytest.mark.parametrize('incl_self', [False, True])
@pytest.mark.parametrize('parts, expect', [
    # 24words - 3 parts
    (['romance wink lottery autumn shop bring dawn tongue range crater truth ability miss spice fitness easy legal release recall obey exchange recycle dragon room',
      'lion misery divide hurry latin fluid camp advance illegal lab pyramid unaware eager fringe sick camera series noodle toy crowd jeans select depth lounge',
      'vault nominee cradle silk own frown throw leg cactus recall talent worry gadget surface shy planet purpose coffee drip few seven term squeeze educate',],
     'silent toe meat possible chair blossom wait occur this worth option bag nurse find fish scene bench asthma bike wage world quit primary indoor'),
    # 18words - 3 parts
    (['example twelve meadow embrace neither sign ribbon equal inspire guess episode piece fatal unlock prefer unhappy vanish curtain',
      'ostrich present hold dwarf area say act carpet eight jeans student warfare access cause offer suit dawn height',
      'sure lawsuit half gym fatal column remain dash cage orchard frame reform robust social inspire online evolve lobster'],
     'ancient dish minute goddess smooth foil auction floor bean mimic scale transfer trumpet alter echo push mass task'),
    # 12words - 3 parts
    (['become wool crumble brand camera cement gloom sell stand once connect stage',
      'save saddle indicate embrace detail weasel spread life staff mushroom bicycle light',
      'unlock damp injury tape enhance pause sheriff onion valley panic finger moon'],
     'drama jeans craft mixture filter lamp invest suggest vacant neutral history swim'),
    # random generated
    *random_test_cases()
])
def test_import_xor(incl_self, parts, expect, restore_seed_xor, way, is_q1):
    if not is_q1 and "qr" in way:
        raise pytest.skip("Q only")
    restore_seed_xor(parts, expect, incl_self, way=way)


@pytest.mark.parametrize('incl_self', [False, True])
@pytest.mark.parametrize("parts, expect", [
    ([zero32] * 2, zero32),
    ([zero24] * 2, zero24),
    ([zero16] * 2, zero16),
    ([ones32] * 7, ones32),
    ([ones24] * 7, ones24),
    ([ones16] * 7, ones16),
    ([ones32] * 4, zero32),
    ([ones24] * 4, zero24),
    ([ones16] * 4, zero16),
])
def test_import_xor_zeros_ones(incl_self, parts, expect, restore_seed_xor):
    restore_seed_xor(parts, expect, incl_self, False,
                     is_master_tmp_fail=True if incl_self else False)


@pytest.mark.parametrize('num_words', [12, 18, 24])
@pytest.mark.parametrize('qty', [2, 3, 4])
@pytest.mark.parametrize('trng', [False, True])
def test_xor_split(num_words, qty, trng, goto_home, pick_menu_item, cap_story, need_keypress,
                   cap_menu, get_secrets, pass_word_quiz, set_seed_words, press_select,
                   seed_story_to_words, is_q1, cap_screen_qr):

    set_seed_words(proper[num_words])

    goto_home()
    pick_menu_item('Advanced/Tools')
    pick_menu_item('Danger Zone')
    pick_menu_item('Seed Functions')
    pick_menu_item('Seed XOR')
    pick_menu_item('Split Existing')
    time.sleep(.01)
    title, body = cap_story()

    assert 'Seed XOR Split' in body
    assert 'ANY ONE' in body
    assert 'ALL FUNDS' in body
    assert str(qty) in body
    need_keypress(str(qty))

    time.sleep(.01)
    title, body = cap_story()
    assert f"Split Into {qty} Parts" in body
    # assert f"{qty*24} words" in body

    if trng:
        need_keypress('2')
    else:
        press_select()

    time.sleep(.01)
    title, body = cap_story()

    assert "Record these" in title
    assert f'{qty} lists of {num_words}-words' in body
    assert all((f'Part {chr(n+65)}:' in body) for n in range(qty))

    if is_q1:
        _, *prts, _, chk_prt, _ = body.split("\n\n")
        parts = [seed_story_to_words(prt) for prt in prts]
        assert len(parts) == qty
        assert all(len(prt) == num_words for prt in parts)
        chk_word = seed_story_to_words(chk_prt)[0]
        assert chk_word

        need_keypress(KEY_QR)
        p_all = []
        for i in range(len(parts)):
            p = cap_screen_qr().decode("ascii")  # SeedQR
            pparts = [p[pos:pos + 4] for pos in range(0, len(p), 4)]
            pwords = [wordlist[int(n)] for n in pparts]
            p_all.append(pwords)
            need_keypress(KEY_RIGHT)
            time.sleep(.1)

        press_select()  # exit QR display
        assert p_all == parts
    else:
        words = [ln[4:] for ln in body.split('\n') if ln[2:4] == ': ']
        parts = [words[pos:pos + num_words] for pos in range(0, num_words * qty, num_words)]

        assert len(words) == (num_words * qty) + 1  # check word
        chk_word = words[-1]

    expect = get_secrets()['mnemonic'].split()
    assert expect[-1] == chk_word

    for part in parts[1:]:
        assert part != parts[0]
        # words on same indexes do not necessarily need to differ
        # assert all(parts[0][n] != part[n] for n in range(num_words))

    x = [0]*num_words
    for part in parts:
        for n, word in enumerate(part):
            x[n] ^= wordlist.index(word)

    assert len(set(x)) > 4

    #x[-1] &= 0x700
    got = [wordlist[i] for i in x[:-1]]
    assert len(got) == (num_words -1)
    assert got == expect[0:-1]
    
    count, title, body = pass_word_quiz(parts[0], prefix='A')
    assert count == num_words
    for n, part in enumerate(parts[1:]):
        count, title, body = pass_word_quiz(part, prefix=chr(65+n+1), preload=(title, body))
        assert count == num_words

    assert 'Quiz Passed' in body

@pytest.mark.parametrize('num_words', [12, 18, 24])
def test_import_zero_set(num_words, goto_home, pick_menu_item, cap_story, need_keypress,
                         get_secrets, word_menu_entry, reset_seed_words, set_seed_words,
                         choose_by_word_length, press_select, cap_menu, press_cancel, OK):

    set_seed_words(proper[num_words])

    # look for a warning
    goto_home()
    pick_menu_item('Advanced/Tools')
    pick_menu_item('Danger Zone')
    pick_menu_item('Seed Functions')
    pick_menu_item('Seed XOR')
    pick_menu_item('Restore Seed XOR')
    time.sleep(.01)
    title, body = cap_story()
    assert 'all the parts' in body
    assert f"Press {OK} for 24 words" in body
    assert "press (1)" in body
    assert "press (2)" in body

    choose_by_word_length(num_words)
    time.sleep(0.01)

    title, body = cap_story()
    assert 'you have a seed already' in body
    assert '(1) to include this Coldcard' in body
    press_select()

    #time.sleep(0.01)
    for n in range(2):
        word_menu_entry(ones[num_words].split())

        time.sleep(0.01)
        title, body = cap_story()
        assert f"You've entered {n+1} parts so far" in body
        if n + 1 > 1:
            assert "Or (2) if done" in body
        else:
            assert "Or (2)" not in body

        if n == 1:
            assert 'ZERO WARNING' in body
            press_cancel()
            time.sleep(.1)
            _, story = cap_story()
            if "Throw away" in story:
                press_select()
            return

        need_keypress('1')

    raise pytest.fail("reached")

@pytest.mark.parametrize('parts, expect', [
    # 24words - 3 parts
    (['romance wink lottery autumn shop bring dawn tongue range crater truth ability miss spice fitness easy legal release recall obey exchange recycle dragon room',
      'lion misery divide hurry latin fluid camp advance illegal lab pyramid unaware eager fringe sick camera series noodle toy crowd jeans select depth lounge',
      'vault nominee cradle silk own frown throw leg cactus recall talent worry gadget surface shy planet purpose coffee drip few seven term squeeze educate',],
     'silent toe meat possible chair blossom wait occur this worth option bag nurse find fish scene bench asthma bike wage world quit primary indoor'),
    # 18words - 3 parts
    (['example twelve meadow embrace neither sign ribbon equal inspire guess episode piece fatal unlock prefer unhappy vanish curtain',
      'ostrich present hold dwarf area say act carpet eight jeans student warfare access cause offer suit dawn height',
      'sure lawsuit half gym fatal column remain dash cage orchard frame reform robust social inspire online evolve lobster'],
     'ancient dish minute goddess smooth foil auction floor bean mimic scale transfer trumpet alter echo push mass task'),
    # 12words - 3 parts
    (['become wool crumble brand camera cement gloom sell stand once connect stage',
      'save saddle indicate embrace detail weasel spread life staff mushroom bicycle light',
      'unlock damp injury tape enhance pause sheriff onion valley panic finger moon'],
     'drama jeans craft mixture filter lamp invest suggest vacant neutral history swim'),
    # random generated
    *random_test_cases()
])
def test_xor_import_empty(parts, expect, pick_menu_item, cap_story, need_keypress,
                          cap_menu, word_menu_entry, get_secrets, reset_seed_words,
                          unit_test, expect_ftux, choose_by_word_length, OK):

    # test import when wallet empty
    if expect is None:
        parts, expect = prepare_test_pairs(*parts)

    num_words = len(expect.split())
    unit_test('devtest/clear_seed.py')

    m = cap_menu()
    assert m[0] == 'New Seed Words'    
    pick_menu_item('Import Existing')
    pick_menu_item('Seed XOR')

    time.sleep(0.01)
    title, body = cap_story()
    assert 'all the parts' in body
    assert f"Press {OK} for 24 words" in body
    assert "press (1)" in body
    assert "press (2)" in body
    choose_by_word_length(num_words)
    time.sleep(0.01)

    for n, part in enumerate(parts):
        word_menu_entry(part.split())

        time.sleep(0.01)
        title, body = cap_story()
        assert f"You've entered {n + 1} parts so far" in body
        if n + 1 > 1:
            assert "Or (2) if done" in body
        else:
            assert "Or (2)" not in body

        if n != len(parts)-1:
            assert 'ZERO WARNING' not in body
            need_keypress('1')
        else:
            # correct anticipated checksum word
            chk_word = expect.split()[-1]
            assert f"{num_words}: {chk_word}" in body
            if expect == zeros[num_words]:
                assert 'ZERO WARNING' in body

    # install seed ... causes reset on real device
    need_keypress('2')

    time.sleep(0.01)

    # main menu should be "ready to sign" now
    expect_ftux()

    assert get_secrets()['mnemonic'] == expect
    reset_seed_words()


def test_blank_tmp_seed_xor_restore(unit_test, goto_eph_seed_menu, pick_menu_item, cap_story,
                                    choose_by_word_length, word_menu_entry, need_keypress, OK,
                                    confirm_tmp_seed, verify_ephemeral_secret_ui, reset_seed_words):
    # From the Temporary Seed menu, Seed XOR restore must not persist into a blank SE.
    parts = [zero16, ones16]
    expect = ones16
    num_words = 12

    unit_test('devtest/clear_seed.py')

    goto_eph_seed_menu()
    pick_menu_item('Restore Seed XOR')

    time.sleep(0.1)
    title, body = cap_story()
    assert 'all the parts' in body
    assert f"Press {OK} for 24 words" in body
    assert "press (1)" in body
    assert "press (2)" in body

    choose_by_word_length(num_words)
    time.sleep(0.01)

    for n, part in enumerate(parts):
        word_menu_entry(part.split())

        time.sleep(0.01)
        title, body = cap_story()
        assert f"You've entered {n + 1} parts so far" in body

        if n != len(parts) - 1:
            assert "Or (2)" not in body
            need_keypress('1')
        else:
            assert "Or (2) if done" in body
            assert f"{num_words}: {expect.split()[-1]}" in body

    need_keypress('2')
    confirm_tmp_seed(seedvault=False)
    verify_ephemeral_secret_ui(mnemonic=expect.split(), seed_vault=False)
    reset_seed_words()


@pytest.mark.parametrize("num_words", [12, 24])
@pytest.mark.parametrize("num_parts", [2, 4, 20])
@pytest.mark.parametrize("incl_self", [True, False])
def test_seed_vault_xor(num_words, num_parts, incl_self, goto_eph_seed_menu, seed_vault_enable,
                        generate_ephemeral_words, reset_seed_words, restore_main_seed,
                        pick_menu_item, cap_story, choose_by_word_length, need_keypress,
                        press_select, cap_menu, is_q1, verify_ephemeral_secret_ui,
                        confirm_tmp_seed, set_seed_words, get_secrets):
    reset_seed_words()
    if incl_self and num_words != 24:
        set_seed_words(proper[num_words])

    seed_vault_enable(True)
    words = []
    for i in range(num_parts - int(incl_self)):
        words.append(generate_ephemeral_words(num_words=num_words, seed_vault=True))

    xfps = [
        '[%s]' % BIP32Node.from_master_secret(
                    Mnemonic("english").to_seed(" ".join(w))
                ).fingerprint().hex().upper()
        for w in words
    ]

    restore_main_seed(seed_vault=True)
    pick_menu_item("Advanced/Tools")
    pick_menu_item("Danger Zone")
    pick_menu_item("Seed Functions")
    pick_menu_item("Seed XOR")
    pick_menu_item("Restore Seed XOR")
    time.sleep(.01)
    title, body = cap_story()

    assert 'all the parts' in body

    choose_by_word_length(num_words)
    time.sleep(0.01)

    title, body = cap_story()
    assert 'you have a seed already' in body
    if incl_self:
        assert '(1) to include this Coldcard' in body
        need_keypress('1')
        words.append(get_secrets()["mnemonic"].split())
    else:
        press_select()

    time.sleep(.1)
    title, body = cap_story()
    assert "Seed Vault" in body
    need_keypress("2")
    m = cap_menu()
    for mi in m:
        if mi.split()[1] in xfps:
            need_keypress("1")
        need_keypress(KEY_DOWN if is_q1 else "8")
    press_select()
    time.sleep(.1)
    title, story = cap_story()
    assert f"entered {num_parts} parts so far" in story
    target_words = Mnemonic("english").to_mnemonic(
        xor(*[Mnemonic("english").to_entropy(" ".join(w)) for w in words])
    ).split()
    assert f"{num_words}: {target_words[-1]}" in story
    need_keypress("2")
    confirm_tmp_seed(seedvault=True)
    verify_ephemeral_secret_ui(target_words, seed_vault=True)

@pytest.mark.parametrize('how', ['dead', 'live', 'default'])
@pytest.mark.parametrize('num_words,qty', [(12, 2), (18, 4), (24, 3)])
def test_xor_split_self_hedged(how, num_words, qty, split_entropy, set_seed_words, goto_home,
                               pick_menu_item, cap_story, need_keypress, press_select,
                               seed_story_to_words, pass_word_quiz, is_q1):
    # Self-Hedging: with dead noise each random part is sha256d of the masks of the seed and of
    # one fresh draw of device entropy; with live noise it is not. The default split is derived
    # from the seed alone and draws nothing.
    set_seed_words(proper[num_words])
    split_entropy(how == 'dead')

    goto_home()
    pick_menu_item('Advanced/Tools')
    pick_menu_item('Danger Zone')
    pick_menu_item('Seed Functions')
    pick_menu_item('Seed XOR')
    pick_menu_item('Split Existing')
    time.sleep(.01)
    need_keypress(str(qty))
    time.sleep(.01)
    if how == 'default':
        press_select()
    else:
        need_keypress('2')
    time.sleep(.1)
    title, body = cap_story()
    assert "Record these" in title

    if is_q1:
        _, *prts, _, chk_prt, _ = body.split("\n\n")
        parts = [seed_story_to_words(prt) for prt in prts]
    else:
        words = [ln[4:] for ln in body.split('\n') if ln[2:4] == ': ']
        parts = [words[pos:pos + num_words] for pos in range(0, num_words * qty, num_words)]
    assert len(parts) == qty

    secret = bytes(Mnemonic('english').to_entropy(proper[num_words]))
    ent, se_reads = split_entropy.drawn()
    if how == 'default':
        assert ent == se_reads == []
    else:
        assert len(ent) == 1 and se_reads == [1, 2]

    want = []
    for i in range(qty - 1):
        if how == 'default':
            here = b'Batshitoshi ' + secret + b'%d of %d parts' % (i, qty)
        else:
            here = hedge_mask(secret, ent[0], b'xor-part', b'%d of %d' % (i, qty), len(secret))
        mask = hashlib.sha256(hashlib.sha256(here).digest()).digest()[:len(secret)]
        want.append(Mnemonic('english').to_mnemonic(mask).split())
    assert (parts[:-1] == want) == (how != 'live')

    count, title, body = pass_word_quiz(parts[0], prefix='A')
    for n, part in enumerate(parts[1:]):
        count, title, body = pass_word_quiz(part, prefix=chr(65+n+1), preload=(title, body))
    assert 'Quiz Passed' in body

# EOF

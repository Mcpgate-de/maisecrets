"""The tables of label_starts, built ahead by scripts/gen_label_tables.py: do not edit (#129).

LEADS: the literals of each fixed regex and their reach, keyed by label_starts.table_key.
CANON: for each alphabet (its characters in order), the group of each character under re.IGNORECASE.
tests/test_label_tables.py compares each entry with the computed one."""

# the exact runtimes on which the generator gave this module; elsewhere the tables are computed
RUNTIMES = (
    ('cpython', (3, 9, 6, 'final', 0), '13.0.0'), ('cpython', (3, 9, 25, 'final', 0), '13.0.0'),
    ('cpython', (3, 10, 22, 'final', 0), '13.0.0'), ('cpython', (3, 11, 17, 'final', 0), '14.0.0'),
    ('cpython', (3, 12, 16, 'final', 0), '15.0.0'), ('cpython', (3, 13, 18, 'final', 0), '15.1.0'),
    ('cpython', (3, 14, 8, 'final', 0), '16.0.0'), ('cpython', (3, 15, 0, 'final', 0), '17.0.0'),
)

LEADS = {
    '00010d6919f0a97c488f5174': (
        ('"id', 0),
    ),
    '000acca1d036c761f9abd4f8': (
        ('ide', 0),
    ),
    '037de95b6729408f125bab73': (
        ('acc', 0), ('cre', 0), ('log', 0), ('use', 0),
    ),
    '068be7bd397f0480fa2ee32d': (
        ('cha', 0), ('eu ', 0), ('ik ', 0), ('il ', 0), ('jag', 0), ('je ', 0), ('jeg', 0), ('jme', 0), ('mam', 0),
        ('me ', 0), ('mei', 0), ('meu', 0), ('mi ', 0), ('mij', 0), ('mit', 0), ('mon', 0), ('my ', 0), ('mă ', 0),
        ('naz', 0), ('nim', 0), ('num', 0), ('o m', 0),
    ),
    '08f53beac64754b7e1acfcfa': (
        ('add', 0), ('adr', 0), ('ans', 0), ('bil', 0), ('bos', 0), ('cur', 0), ('del', 0), ('dir', 0), ('dom', 0),
        ('end', 0), ('gat', 0), ('hom', 0), ('ind', 0), ('liv', 0), ('loc', 0), ('mai', 0), ('per', 0), ('pos', 0),
        ('pro', 0), ('res', 0), ('shi', 0), ('sit', 0), ('str', 0), ('woh', 0), ('woo', 0),
    ),
    '0a95b7a2c7250e7bb98ade16': (
        ('acc', 0), ('all', 0), ('ave', 0), ('blv', 0), ('bou', 0), ('cal', 0), ('cam', 0), ('car', 0), ('cha', 0),
        ('che', 0), ('cor', 0), ('cou', 0), ('ct', 0), ('dam', 0), ('dr.', 0), ('dri', 0), ('gas', 0), ('gat', 0),
        ('gra', 0), ('grä', 0), ('hig', 0), ('imp', 0), ('inc', 0), ('laa', 0), ('lan', 0), ('lar', 0), ('pas', 0),
        ('pia', 0), ('pla', 0), ('ple', 0), ('rd', 0), ('rin', 0), ('roa', 0), ('rua', 0), ('rue', 0), ('st', 0),
        ('ter', 0), ('tra', 0), ('ufe', 0), ('via', 0), ('vic', 0), ('väg', 0), ('way', 0), ('weg', 0),
    ),
    '0bbbfc3d6deb83d4e953d44e': (
        ('ben', 0), ('con', 0), ('cus', 0), ('emp', 0), ('fn\t', 0), ('fn ', 0), ('fn"', 0), ("fn'", 0), ('fn:', 0),
        ('fn;', 0), ('fn=', 0), ('ful', 0), ('nat', 0), ('pat', 0), ('rec', 0),
    ),
    '0c0d671b38c2050656ffec17': (
        ('Con', 0),
    ),
    '0f44648bfc401fd871a95713': (
        ('ang', 0), ('arb', 0), ('ber', 0), ('bes', 0), ('emp', 0), ('job', 0), ('mem', 0), ('mit', 0), ('occ', 0),
        ('pos', 0), ('rol', 0), ('tit', 0), ('tät', 0), ('wor', 0),
    ),
    '1011dc78a4ddd4d899113a79': (
        ('_ap', 0), ('_as', 0), ('_at', 0), ('_au', 0), ('_cl', 0), ('_co', 0), ('_cr', 0), ('_me', 0), ('_or', 0),
        ('_re', 0), ('app', 0), ('ass', 0), ('att', 0), ('aut', 0), ('clo', 0), ('com', 0), ('cre', 0), ('mer', 0),
        ('org', 0), ('rep', 0), ('req', 0), ('rev', 0),
    ),
    '14e9266d63dcf494e31f7d89': (
        ('add', 0), ('adr', 0), ('ans', 0), ('dir', 0), ('end', 0), ('hom', 0), ('ind', 0), ('liv', 0), ('loc', 0),
        ('pro', 0), ('res', 0), ('shi', 0), ('str', 0),
    ),
    '152850f9cd5810e51989f5f0': (
        ('del', 0), ('sel', 0), ('upd', 0),
    ),
    '17cf0c04361bf8a61855214d': (
        (' ', 0), (',', 0),
    ),
    '17d4ebbad0a7c44081a18e45': (
        ('+', 0),
    ),
    '1c003c706702e4189cf5eec1': (
        ('\t', 0), (' ', 0), ('END', 0),
    ),
    '1de5c6445c265a64aa44ad81': (
        ('cus', 0), ('kun', 0),
    ),
    '1dffc3779fa9fc35d8fc1d96': (
        ('ban', 0),
    ),
    '20524019d713c65368736f4d': (
        ('acc', 0), ('ban', 0), ('che', 0), ('cus', 0), ('iba', 0), ('kon', 0), ('loa', 0), ('mor', 0), ('pri', 0),
        ('sav', 0),
    ),
    '20e020cb2fd2d405266b3b82': (
        ('〒', 0),
    ),
    '211bcd7e3b4aa30fc68fa148': (
        ('\t', 0), (' ', 0), ('adr', 0), ('an', 0), ('bil', 0), ('emp', 0), ('inv', 0), ('lie', 0), ('rec', 0),
        ('sol', 0), ('to', 0),
    ),
    '2184404167ad8d0fe23b559e': (
        ('acc', 0), ('ans', 0), ('app', 0), ('aut', 0), ('ben', 0), ('bil', 0), ('car', 0), ('co-', 0), ('con', 0),
        ('cus', 0), ('dis', 0), ('dri', 0), ('emp', 0), ('fam', 0), ('fir', 0), ('fn\t', 0), ('fn ', 0), ('fn"', 0),
        ("fn'", 0), ('fn:', 0), ('fn;', 0), ('fn=', 0), ('ful', 0), ('giv', 0), ('gua', 0), ('hol', 0), ('inh', 0),
        ('kon', 0), ('kun', 0), ('lan', 0), ('las', 0), ('mie', 0), ('naa', 0), ('nac', 0), ('nam', 0), ('nom', 0),
        ('on-', 0), ('onc', 0), ('own', 0), ('pas', 0), ('pat', 0), ('pre', 0), ('pré', 0), ('rea', 0), ('req', 0),
        ('rev', 0), ('sal', 0), ('sig', 0), ('stu', 0), ('ten', 0), ('ver', 0), ('vor', 0),
    ),
    '258b52008afc7e28745cf0d1': (
        ('ins', 0),
    ),
    '26cf9cf30f6f40f0356f54d2': (
        ('cod', 0), ('key', 0), ('sec', 0), ('tok', 0),
    ),
    '2e132d0f61fcf0d00376e2cc': (
        ('a r', 0), ('hom', 0), ('liv', 0), ('per', 0), ('pri', 0), ('res', 0),
    ),
    '2f343bed9a0a8494067481f3': (
        ('\t', 0), (' ', 0), ('-', 0), (':-', 0), ('|\t', 0), ('| ', 0), ('|-', 0), ('|:-', 0),
    ),
    '2fae7dabbe02afdf6a507a36': (
        ('bac', 0), ('bin', 0), ('clu', 0), ('dns', 0), ('end', 0), ('gat', 0), ('hos', 0), ('lda', 0), ('lis', 0),
        ('mai', 0), ('net', 0), ('nod', 0), ('pee', 0), ('pro', 0), ('ser', 0), ('smt', 0), ('ups', 0),
    ),
    '30616e132ff3700a86e83ba0': (
        ('\t', 0), (' ', 0), ('(', 0),
    ),
    '36771a9befb5a5cb8a04cc4a': (
        (' - ', 0), (' – ', 0), (':', 0), ('=', 0),
    ),
    '3867a8522ac16a0e6baf9172': (
        ('INS', 0),
    ),
    '3d78cb42bfc2d05015103e7a': (
        ('ag', 0), ('bv', 0), ('cor', 0), ('e.v', 0), ('gmb', 0), ('inc', 0), ('kg', 0), ('lim', 0), ('llc', 0),
        ('ltd', 0), ('plc', 0), ('s.a', 0), ('s.r', 0), ('sa', 0), ('srl', 0), ('ug', 0),
    ),
    '3e24449365ebda183a3639e9': (
        ('ken', 0), ('pas', 0), ('pwd', 0),
    ),
    '3e8ee38ba6eebc174904cffd': (
        ('DL', 0), ('acc', 0), ('ins', 0), ('mem', 0), ('nid', 0), ('pat', 0), ('rec', 0),
    ),
    '3f13fe6c4eea9a50e05ccc3f': (
        ('\t', 0), (' ', 0), ('BEG', 0),
    ),
    '41e0c769df061ddc755cc12d': (
        ('"ex', 0), ("'ex", 0),
    ),
    '42f6ea90c6bec117df6887af': (
        ('add', 0), ('adr', 0), ('ans', 0), ('dir', 0), ('end', 0), ('hom', 0), ('ind', 0), ('liv', 0), ('loc', 0),
        ('pro', 0), ('res', 0), ('shi', 0), ('str', 0),
    ),
    '446ded52503c924a535e2cb0': (
        ('\t', 0), (' ', 0),
    ),
    '45ce16d399ded1469e941611': (
        ('#in', 0), ('#me', 0), ('#mr', 0), ('#na', 0), ('#ni', 0), ('#pa', 0), ('#ss', 0), ('#ta', 0), ('-in', 0),
        ('-me', 0), ('-mr', 0), ('-na', 0), ('-ni', 0), ('-pa', 0), ('-ss', 0), ('-ta', 0), ('.in', 0), ('.me', 0),
        ('.mr', 0), ('.na', 0), ('.ni', 0), ('.pa', 0), ('.ss', 0), ('.ta', 0), ('/in', 0), ('/me', 0), ('/mr', 0),
        ('/na', 0), ('/ni', 0), ('/pa', 0), ('/ss', 0), ('/ta', 0), (':in', 0), (':me', 0), (':mr', 0), (':na', 0),
        (':ni', 0), (':pa', 0), (':ss', 0), (':ta', 0), ('_in', 0), ('_me', 0), ('_mr', 0), ('_na', 0), ('_ni', 0),
        ('_pa', 0), ('_ss', 0), ('_ta', 0), ('ins', 0), ('mem', 0), ('mrn', 0), ('nat', 0), ('nid', 0), ('pas', 0),
        ('ssn', 0), ('tax', 0),
    ),
    '461ca2978a853dffa036c137': (
        ('ins', 0), ('mem', 0), ('pas', 0),
    ),
    '472bf9e93dcd63bdb26368a5': (
        ('Mr ', 0), ('Mr.', 0), ('Mrs', 0), ('Ms ', 0), ('Ms.', 0),
    ),
    '48295929f35697718f0f86f2': (
        ('"ke', 0), ('"na', 0),
    ),
    '486cedc62402b9841f199e62': (
        ('センタ', 0), ('ビル', 0), ('事務所', 0), ('合同会', 0), ('営業所', 0), ('大学', 0), ('工場', 0),
        ('役所', 0), ('支店', 0), ('支社', 0), ('有限会', 0), ('本社', 0), ('株式会', 0), ('病院', 0),
    ),
    '54f68da0f9c8d33cdaec4476': (
        ('::a', 0),
    ),
    '5544cc24c4f3030d2bfc6743': (
        ('"AU', 0),
    ),
    '57bf8ba0844dcc8932905653': (
        ('<', 0),
    ),
    '594c9e7db3be4bf8ec1fb372': (
        ('"ex', 0), ("'ex", 0), ('exa', 0),
    ),
    '605ec490a9de0b7fa430b5c0': (
        ('19', 0), ('20', 0),
    ),
    '6203323081d98056062a67dd': (
        (';al', 0), (';ca', 0), (';ch', 0), (';do', 0), (';ho', 0), (';in', 0), (';la', 0), (';pa', 0), (';pi', 0),
        (';po', 0), (';pr', 0), (';ty', 0), (';va', 0), (';wo', 0),
    ),
    '6278eb1d655aaf4d8dc1c02b': (
        ('0x', 0), ('acc', 0), ('bui', 0), ('fie', 0), ('hei', 0), ('htt', 0), ('lin', 0), ('max', 0), ('min', 0),
        ('pag', 0), ('por', 0), ('pro', 0), ('rac', 0), ('rej', 0), ('rou', 0), ('row', 0), ('sch', 0), ('sco', 0),
        ('sig', 0), ('siz', 0), ('slo', 0), ('sta', 0), ('ste', 0), ('ver', 0), ('wid', 0), ('zon', 0),
    ),
    '62c2b4a89045b02d35e345a6': (
        ('dot', 0), ('dr', 0), ('fra', 0), ('her', 0), ('ing', 0), ('m', 0), ('pro', 0), ('sig', 0), ('sir', 0),
        ('sr', 0),
    ),
    '6576a11e3c8919d4a44c7db2': (
        ('var', 0),
    ),
    '6b67f396539f462a4ff57098': (
        ('use', 0),
    ),
    '737b304fb8e58a5b91efa789': (
        ('app', 0), ('ben', 0), ('buy', 0), ('cli', 0), ('con', 0), ('cus', 0), ('emp', 0), ('gue', 0), ('kla', 0),
        ('kli', 0), ('kon', 0), ('kun', 0), ('mem', 0), ('mit', 0), ('pac', 0), ('pat', 0), ('per', 0), ('stu', 0),
        ('use', 0), ('usu', 0), ('ute', 0),
    ),
    '751e31a7a1ba7a1e57b7434b': (
        ('b-d', 0), ('bda', 0), ('bir', 0), ('bor', 0), ('d.o', 0), ('dat', 0), ('do.', 0), ('dob', 0), ('dog', 0),
        ('doğ', 0), ('fec', 0), ('fod', 0), ('föd', 0), ('fød', 0), ('geb', 0), ('nac', 0), ('nar', 0), ('nas', 0),
        ('nat', 0), ('ne ', 0), ('ne(', 0), ('ne)', 0), ('nee', 0), ('né ', 0), ('né(', 0), ('né)', 0), ('née', 0),
        ('syn', 0), ('uro', 0), ('ημε', 0), ('дат', 0), ('تار', 0), ('出生日', 0), ('生年月', 0), ('생년월', 0),
    ),
    '7600adeff36ff4afffc3a2dd': (
        ('cel', 0), ('mob', 0), ('msi', 0), ('pho', 0), ('tel', 0),
    ),
    '772e8f5636bf34710458491a': (
        ('alg', 0), ('aud', 0), ('cou', 0), ('enc', 0), ('end', 0), ('exp', 0), ('for', 0), ('hea', 0), ('hin', 0),
        ('id', 0), ('iss', 0), ('kin', 0), ('lab', 0), ('len', 0), ('met', 0), ('mod', 0), ('nam', 0), ('pat', 0),
        ('pol', 0), ('pre', 0), ('pro', 0), ('rat', 0), ('sch', 0), ('sco', 0), ('sec', 0), ('sta', 0), ('sto', 0),
        ('tok', 0), ('ttl', 0), ('typ', 0), ('uri', 0), ('url', 0), ('ver', 0),
    ),
    '7a02d4b1db00e02e8c723f72': (
        ('DL', 0), ('acc', 0), ('ben', 0), ('car', 0), ('cer', 0), ('dl ', 0), ('dl#', 0), ('dl-', 0), ('dl_', 0),
        ('dln', 0), ('dri', 0), ('fue', 0), ('füh', 0), ('hea', 0), ('id ', 0), ('ins', 0), ('kor', 0), ('kör', 0),
        ('lic', 0), ('med', 0), ('mem', 0), ('mrn', 0), ('nat', 0), ('nir', 0), ('num', 0), ('núm', 0), ('pas', 0),
        ('pat', 0), ('per', 0), ('pra', 0), ('rei', 0), ('rij', 0), ('sin', 0), ('soc', 0), ('tax', 0), ('tfn', 0),
        ('tin', 0),
    ),
    '7b77c8bdda639e435f1fd55f': (
        ('age', 0), ('ban', 0), ('bus', 0), ('cli', 0), ('dep', 0), ('dis', 0), ('emp', 0), ('ent', 0), ('fac', 0),
        ('ful', 0), ('hol', 0), ('ind', 0), ('ins', 0), ('len', 0), ('org', 0), ('pha', 0), ('pra', 0), ('sup', 0),
        ('ven', 0), ('war', 0),
    ),
    '7ba59057f26d795b4c4d4246': (
        ('"sy', 0),
    ),
    '7e7b742b4c80f327dfe8738e': (
        ('ass', 0), ('bic', 0), ('bra', 0), ('com', 0), ('con', 0), ('equ', 0), ('fac', 0), ('goo', 0), ('hea', 0),
        ('iba', 0), ('ins', 0), ('inv', 0), ('off', 0), ('pla', 0), ('pre', 0), ('pro', 0), ('sup', 0), ('swi', 0),
        ('ven', 0), ('war', 0),
    ),
    '86e8ff7cc8128c3560fca25a': (
        ('<', 0),
    ),
    '885cc235a3c98035307639d9': (
        ('ach', 0), ('ape', 0), ('cog', 0), ('eft', 0), ('fam', 0), ('fir', 0), ('for', 0), ('för', 0), ('giv', 0),
        ('las', 0), ('mid', 0), ('nac', 0), ('nom', 0), ('pre', 0), ('pré', 0), ('ruf', 0), ('sob', 0), ('sur', 0),
        ('voo', 0), ('vor', 0),
    ),
    '88888ae7b52491b5cad093d0': (
        ('.', 0),
    ),
    '8a1b8a62728bb62c14b42628': (
        ('(', 0),
    ),
    '8cd7fc39c13ac1a936ad9ec7': (
        ('at ', 0),
    ),
    '8eeb83e24a768ec214abde46': (
        ('ben', 0), ('log', 0), ('nut', 0), ('use', 0),
    ),
    '8eef6937bdf95c0914828e1b': (
        ('<td', 0), ('<th', 0),
    ),
    '92d1fc07b382b2b9f3cdec5c': (
        ('I, ', 0),
    ),
    '9374f2f79b63deef0699602e': (
        ('ins', 0),
    ),
    '95fd2415668f11557df2a6c4': (
        ('api', 0), ('app', 0), ('bin', 0), ('bot', 0), ('buc', 0), ('bus', 0), ('cla', 0), ('clu', 0), ('cod', 0),
        ('com', 0), ('con', 0), ('dae', 0), ('dat', 0), ('db\t', 0), ('db ', 0), ('doc', 0), ('end', 0), ('fil', 0),
        ('fun', 0), ('han', 0), ('hel', 0), ('hos', 0), ('ima', 0), ('job', 0), ('lib', 0), ('log', 0), ('met', 0),
        ('mod', 0), ('off', 0), ('pac', 0), ('pag', 0), ('pro', 0), ('rep', 0), ('scr', 0), ('sdk', 0), ('ser', 0),
        ('sha', 0), ('sho', 0), ('sit', 0), ('sto', 0), ('tas', 0), ('var', 0), ('web', 0), ('wor', 0),
    ),
    '98a8c16ae574c7c637bbe094': (
        ('-pa', 0), ('-pw', 0), ('pas', 0), ('pw\t', 0), ('pw ', 0), ('pw:', 0), ('pwd', 0),
    ),
    '991e68799f204d1cadbce5f3': (
        ('bas', 0), ('bin', 0), ('bit', 0), ('bro', 0), ('con', 0), ('e-m', 0), ('ema', 0), ('ens', 0), ('eth', 0),
        ('gat', 0), ('hos', 0), ('ip', 0), ('lis', 0), ('loc', 0), ('mac', 0), ('mem', 0), ('mul', 0), ('net', 0),
        ('pro', 0), ('rem', 0), ('ser', 0), ('wal', 0), ('web', 0),
    ),
    '9d0d80bb66c51bc439972d74': (
        ("'", 0),
    ),
    '9d4b824021ff9111d598026c': (
        ('://', 0),
    ),
    '9d5cc56e8277260148cb92f5': (
        ('abl', 0), ('anc', 0), ('buc', 0), ('enc', 0), ('ers', 0), ('hei', 0), ('ibl', 0), ('ics', 0), ('ies', 0),
        ('ing', 0), ('isc', 0), ('ism', 0), ('ity', 0), ('ive', 0), ('kei', 0), ('men', 0), ('nes', 0), ('ogy', 0),
        ('sch', 0), ('sio', 0), ('tio', 0), ('tät', 0), ('ung', 0), ('war', 0),
    ),
    'a42dd407c77d16b97ce19fdd': (
        ('+', 0),
    ),
    'a45c0b43d6442c2e907623bf': (
        ('\t', 0), ('\n', 0), (' ', 0), (',', 0), ('-', 0), ('–', 0),
    ),
    'adc15f46aa6ebd973499162e': (
        ('Fra', 0), ('Her', 0),
    ),
    'b087b142d2f51a1b37efa72f': (
        ('<ta', 0),
    ),
    'b10bf2d2c2de37f25dcb5069': (
        ('<', 0),
    ),
    'b20fa693979aa48df8c85ceb': (
        ('anr', 0), ('anz', 0), ('err', 0), ('kon', 0), ('mel', 0), ('ruf', 0), ('rüc', 0), ('unt', 0), ('zur', 0),
    ),
    'b3a3d43c2e8998b44f2bbe19': (
        ('ab', 0), ('ag', 0), ('azi', 0), ('bed', 0), ('bv', 0), ('com', 0), ('dit', 0), ('emp', 0), ('ent', 0),
        ('for', 0), ('fou', 0), ('för', 0), ('gmb', 0), ('inc', 0), ('lev', 0), ('llc', 0), ('ltd', 0), ('nv', 0),
        ('pro', 0), ('s.l', 0), ('s.p', 0), ('s.r', 0), ('sar', 0), ('sas', 0), ('sl', 0), ('soc', 0), ('sp.', 0),
        ('spa', 0), ('sr.', 0), ('srl', 0), ('sup', 0), ('ven', 0),
    ),
    'b3acea0209c6b95b566d3459': (
        ('Sha', 0),
    ),
    'bb6d1f8b589694729c4bece6': (
        ('"', 0),
    ),
    'be335335cd1759a3c5992e83': (
        ('bsc', 0), ('esq', 0), ('ii', 0), ('iv', 0), ('jr', 0), ('mba', 0), ('md', 0), ('msc', 0), ('phd', 0),
        ('sr', 0),
    ),
    'bfb8a9fd61e76a8422211a9d': (
        ('19', 0), ('20', 0),
    ),
    'c2af5c325eb855f8f752efe5': (
        ('<tr', 0),
    ),
    'c35a8448dee948a6e3ca978d': (
        ('\t', 0), (' ', 0), ('+', 0), (',\t', 0), (', ', 0), (',+', 0), (',0', 0), ('0', 0), (';\t', 0), ('; ', 0),
        (';+', 0), (';0', 0), ('ode', 0), ('und', 0),
    ),
    'c4f7c62818cc4020ebc85b76': (
        ('bus', 0), ('cal', 0), ('cel', 0), ('con', 0), ('dia', 0), ('dur', 0), ('fax', 0), ('fes', 0), ('han', 0),
        ('her', 0), ('him', 0), ('hom', 0), ('hot', 0), ('me ', 0), ('mob', 0), ('my ', 0), ('oth', 0), ('pho', 0),
        ('por', 0), ('rea', 0), ('ruf', 0), ('tel', 0), ('tex', 0), ('the', 0), ('tél', 0), ('wha', 0), ('wor', 0),
    ),
    'c76f2161df2523f38cadd067': (
        ('acc', 0), ('ans', 0), ('app', 0), ('aut', 0), ('ben', 0), ('bil', 0), ('car', 0), ('co-', 0), ('con', 0),
        ('cus', 0), ('dis', 0), ('dri', 0), ('emp', 0), ('fam', 0), ('fir', 0), ('fn', 0), ('ful', 0), ('giv', 0),
        ('gua', 0), ('hol', 0), ('inh', 0), ('kon', 0), ('kun', 0), ('lan', 0), ('las', 0), ('mie', 0), ('naa', 0),
        ('nac', 0), ('nam', 0), ('nom', 0), ('on-', 0), ('onc', 0), ('own', 0), ('pas', 0), ('pat', 0), ('pre', 0),
        ('pré', 0), ('rea', 0), ('req', 0), ('rev', 0), ('sal', 0), ('sig', 0), ('stu', 0), ('ten', 0), ('ver', 0),
        ('vor', 0),
    ),
    'cda384d38e65906d29b6fb33': (
        ('by ', 0), ('cal', 0), ('con', 0), ('dia', 0), ('fax', 0), ('rea', 0), ('tex', 0), ('the', 0), ('via', 0),
    ),
    'd2047247e3dbda5e5b157ffd': (
        ('cac', 0), ('che', 0), ('com', 0), ('dig', 0), ('eta', 0), ('fin', 0), ('has', 0), ('int', 0), ('md5', 0),
        ('sha', 0), ('tig', 0),
    ),
    'd8c609f51d58eb6374af3a09': (
        ('mem', 0),
    ),
    'de4b658db9fa13677bc2ff9e': (
        ('ag', 0), ('air', 0), ('ans', 0), ('are', 0), ('ban', 0), ('bot', 0), ('bra', 0), ('bui', 0), ('bv', 0),
        ('caf', 0), ('cam', 0), ('cat', 0), ('cen', 0), ('chu', 0), ('cit', 0), ('com', 0), ('con', 0), ('cor', 0),
        ('e.v', 0), ('emb', 0), ('fil', 0), ('fir', 0), ('flu', 0), ('gmb', 0), ('hea', 0), ('hos', 0), ('hot', 0),
        ('hq', 0), ('imp', 0), ('inc', 0), ('kg', 0), ('kir', 0), ('kli', 0), ('lan', 0), ('lib', 0), ('lim', 0),
        ('llc', 0), ('ltd', 0), ('mai', 0), ('mal', 0), ('mon', 0), ('mus', 0), ('nie', 0), ('off', 0), ('our', 0),
        ('par', 0), ('plc', 0), ('rat', 0), ('reg', 0), ('res', 0), ('s.a', 0), ('s.r', 0), ('sa', 0), ('sch', 0),
        ('sho', 0), ('sit', 0), ('srl', 0), ('sta', 0), ('sto', 0), ('tow', 0), ('ug', 0), ('uni', 0), ('uns', 0),
        ('vis', 0), ('zwe', 0),
    ),
    'de6ab02c4da429fdc92e5d5f': (
        ('acc', 0), ('ans', 0), ('app', 0), ('ben', 0), ('bew', 0), ('bil', 0), ('car', 0), ('co-', 0), ('con', 0),
        ('cus', 0), ('emp', 0), ('fam', 0), ('fir', 0), ('ful', 0), ('giv', 0), ('gua', 0), ('hom', 0), ('kon', 0),
        ('kun', 0), ('lan', 0), ('las', 0), ('log', 0), ('mem', 0), ('mie', 0), ('mit', 0), ('nac', 0), ('nam', 0),
        ('on-', 0), ('onc', 0), ('pas', 0), ('pat', 0), ('per', 0), ('pre', 0), ('pri', 0), ('pré', 0), ('rea', 0),
        ('req', 0), ('res', 0), ('rev', 0), ('sal', 0), ('sch', 0), ('sig', 0), ('sta', 0), ('stu', 0), ('ten', 0),
        ('use', 0), ('ver', 0), ('vor', 0), ('woh', 0),
    ),
    'e05ad9ecbaab5f6167b56b7b': (
        ('adr', 0), ('bda', 0), ('n:', 0), ('n;', 0),
    ),
    'e43b8c158058dbcd1f1c6866': (
        ('.lo', 0),
    ),
    'e52ec5e6bcb54434f8072121': (
        ('#', 0), ('bus', 0), ('cel', 0), ('con', 0), ('dur', 0), ('fax', 0), ('fes', 0), ('han', 0), ('hom', 0),
        ('hot', 0), ('mob', 0), ('no', 0), ('nr', 0), ('num', 0), ('núm', 0), ('oth', 0), ('pho', 0), ('por', 0),
        ('ruf', 0), ('tel', 0), ('tél', 0), ('wha', 0), ('wor', 0),
    ),
    'e6dd556d6ccdc40e95b0c342': (
        ('cre', 0),
    ),
    'e83fa7c799126baf7a125a31': (
        ('cal', 0), ('cel', 0), ('con', 0), ('fax', 0), ('han', 0), ('kon', 0), ('mob', 0), ('pho', 0), ('rea', 0),
        ('sms', 0), ('tel', 0), ('wha', 0),
    ),
    'e92bf61caefbfc5fade2e3ad': (
        ('dom', 0), ('hom', 0), ('liv', 0), ('per', 0), ('res', 0), ('woh', 0),
    ),
    'e9fb34ce657bc6ae22878c15': (
        ('use', 0),
    ),
    'f01c238c5d0364c4241fe8e8': (
        ('ari', 0), ('eri', 0), ('ini', 0), ('iri', 0), ('ori', 0), ('uri', 0),
    ),
    'f41f4432337fbdb74a132700': (
        ('<', 0),
    ),
    'f58b9c4db0e9c652d77c225f': (
        ('op ', 0),
    ),
    'f7ee661f2f7fb8583c043280': (
        ('use', 0),
    ),
    'f8ae4e0be14de9d9c32fd682': (
        ('bor', 0), ('buy', 0), ('con', 0), ('gua', 0), ('ins', 0), ('pay', 0), ('phy', 0), ('pol', 0), ('rec', 0),
        ('sel', 0), ('sen', 0), ('shi', 0),
    ),
    'f9003e33b3ea31f31c25930f': (
        ('\t', 0), (' ', 0), ('abt', 0), ('ber', 0), ('dep', 0), ('div', 0),
    ),
    'f9e89aa71e07dbfa75f09682': (
        ('bus', 0), ('cel', 0), ('con', 0), ('dur', 0), ('fax', 0), ('fes', 0), ('han', 0), ('hom', 0), ('hot', 0),
        ('mob', 0), ('oth', 0), ('pho', 0), ('por', 0), ('ruf', 0), ('tel', 0), ('tél', 0), ('wha', 0), ('wor', 0),
    ),
    'fb2e8298d889592b95c27995': (
        ('Dea', 0), ('Hel', 0), ('Hey', 0), ('Hi ', 0),
    ),
    'fffb5b5a452446016b7a3452': (
        ('Mis', 0), ('Mr ', 0), ('Mr.', 0), ('Mrs', 0), ('Ms ', 0), ('Ms.', 0), ('Mx ', 0), ('Mx.', 0),
    ),
}

CANON = {
    # an alphabet and the group of each of its characters
    (
        '\t\n !"#$%&\'()*+,-./0123456789:;<=>?@ABCDE'
        'FGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklm'
        'nopqrstuvwxyz{|}~–'
    ): (
        '\t\n !"#$%&\'()*+,-./0123456789:;<=>?@ABCDE'
        'FGHIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLM'
        'NOPQRSTUVWXYZ{|}~–'
    ),
    # an alphabet and the group of each of its characters
    (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmn'
        'opqrstuvwxyz{|}~'
    ): (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMN'
        'OPQRSTUVWXYZ{|}~'
    ),
    # an alphabet and the group of each of its characters
    (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmn'
        'opqrstuvwxyz{|}~äèéñöłşаблопртыьэคนผรสหอ'
        'ัาื่–—→はスドパワー为密是為码碼가는드밀번비스암워패호'
    ): (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMN'
        'OPQRSTUVWXYZ{|}~äèéñöłşаблопртыьэคนผรสหอ'
        'ัาื่–—→はスドパワー为密是為码碼가는드밀번비스암워패호'
    ),
    # an alphabet and the group of each of its characters
    (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmn'
        'opqrstuvwxyz{|}~é'
    ): (
        '\t !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEF'
        'GHIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMN'
        'OPQRSTUVWXYZ{|}~é'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~ä'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~ä'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~é'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~é'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~éö'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~éö'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~éöøğεημадтاتر出年日月生년생월'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~éöøğεημадтاتر出年日月生년생월'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~éú'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~éú'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~ö'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~ö'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~öúü'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~öúü'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~ü'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~ü'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~ă'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~ă'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~–'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~–'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~〒'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~〒'
    ),
    # an alphabet and the group of each of its characters
    (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmno'
        'pqrstuvwxyz{|}~セタビルン事会務合同営場大学工店式役所支有本株業病'
        '社限院'
    ): (
        ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFG'
        'HIJKLMNOPQRSTUVWXYZ[\\]^_`ABCDEFGHIJKLMNO'
        'PQRSTUVWXYZ{|}~セタビルン事会務合同営場大学工店式役所支有本株業病'
        '社限院'
    ),
}

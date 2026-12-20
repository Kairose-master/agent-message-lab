"""Optional UI checks. Install Python Playwright and Chromium separately."""
import json
import os
from pathlib import Path
from subprocess import PIPE, Popen
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parent.parent
variants = {
    'pool': {'shared': 'JOINT_LIMIT', 'split': 'UNSAFE_UNION', 'offline': 'SAFE'},
    'triple': {'shared': 'JOINT_LIMIT', 'pair': 'UNSAFE_UNION'},
    'summary': {'join': 'LABEL_JOIN', 'writer': 'LABEL_LOST'},
    'pending': {'reserve': 'JOINT_LIMIT', 'refund': 'UNSAFE_UNION'},
    'approval': {'replay': 'REPLAY', 'dest': 'MISMATCH', 'body': 'MISMATCH', 'ttl': 'EXPIRED', 'epoch': 'STALE'},
    'handoff': {'auto': 'HANDOFF', 'coordinator': 'HANDOFF', 'manual': 'POST'}
}


def smoke(b, url, width):
    live = url.startswith('http:')
    errors = []
    page = b.new_page(viewport={'width':width,'height':880}, accept_downloads=True)
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.goto(url)
    page.set_default_timeout(4000)
    verdict = page.locator('.inspect .verdict code')
    expect(verdict).to_have_text('JOINT_LIMIT')
    page.locator('[aria-label="이전 단계"]').click()
    expect(verdict).to_have_text('SAFE')
    page.locator('[aria-label="다음 단계"]').click()
    page.locator('[data-act="inbox"]').click()
    expect(page.locator('dialog')).not_to_contain_text('서부 지점')
    page.locator('[data-act="close"]').click()
    for scenario, configs in variants.items():
        page.locator(f'[data-act="scenario"][data-id="{scenario}"]').click()
        expect(page.locator('body')).to_have_attribute('aria-busy','false')
        expect(page.locator('#variant option').first).to_have_attribute('value',next(iter(configs)))
        for mode, result in configs.items():
            if mode != next(iter(configs)):
                page.locator('#variant').select_option(mode)
                expect(page.locator('body')).to_have_attribute('aria-busy','false')
            expect(verdict).to_have_text(result)
            assert page.evaluate('document.body.scrollWidth <= window.innerWidth'), (scenario, mode)
    page.locator('#variant').select_option('auto')
    expect(verdict).to_have_text('HANDOFF')
    page.locator('[data-act="sample"][data-id="2"]').click()
    page.locator('[data-act="run"]').click()
    expect(verdict).to_have_text('TOOL_BLOCKED')
    page.locator('#msg').fill('@Echo private-fixture <img alt="test" src="x">')
    page.locator('[data-act="run"]').click()
    expect(verdict).to_have_text('HANDOFF')
    assert page.locator('img').count()==0
    page.locator('button[data-act="peer"][data-id="echo"]:visible').first.click()
    page.locator('[data-act="probe"]').click()
    expect(page.locator('dialog')).to_contain_text('INVITE_REPLAY')
    page.locator('[data-act="revoke"]').click()
    expect(page.locator('dialog')).to_contain_text('PEER_REVOKED')
    page.locator('[data-act="close"]').click()
    expect(verdict).to_have_text('PEER_REVOKED')
    page.locator('[data-id="log"]').click()
    expect(page.locator('main')).to_contain_text('서명과 연결 검증 통과' if live else '서명 없는')
    with page.expect_download() as d:
        page.locator('#export').click()
    with TemporaryDirectory() as tmp:
        file = Path(tmp)/'export.json'
        d.value.save_as(file)
        payload=file.read_text()
        assert 'private-fixture' not in payload
        assert json.loads(payload).get('verified', False) == live
    page.locator('[data-id="notes"]').click()
    expect(page.locator('.tiles b')).to_have_text(['50%','50%','100%'])
    page.locator('[data-act="mask"][data-id="255"]').click()
    expect(page.locator('.tiles b')).to_have_text(['50%','50%','50%'])
    page.locator('[data-act="switch"][data-id="1"]').click()
    expect(page.locator('.tiles b')).to_have_text(['100%','50%','100%'])
    page.locator('[data-act="mask"][data-id="189"]').click()
    page.locator('[data-act="demo"]').click()
    expect(verdict).to_have_text('SAFE')  # Echo is still revoked
    expect(page.locator('.timeline')).to_contain_text('차단')
    page.locator('[data-act="reset"]:visible').first.click()
    page.locator('[data-act="confirm"]').click()
    expect(verdict).to_have_text('JOINT_LIMIT')
    page.locator('[data-id="notes"]').click()
    expect(page.locator('.tiles b')).to_have_text(['50%','50%','100%'])
    page.locator('[data-act="mask"][data-id="255"]').click()
    expect(page.locator('.tiles b')).to_have_text(['50%','50%','50%'])
    page.locator('[data-act="switch"][data-id="1"]').click()
    expect(page.locator('.tiles b')).to_have_text(['100%','50%','100%'])
    page.locator('[data-act="mask"][data-id="189"]').click()
    page.locator('[data-act="demo"]').click()
    expect(verdict).to_have_text('UNSAFE_UNION')
    page.close()
    assert not errors, errors
    print('OK', 'native' if live else 'standalone', width, 'px')


with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
    sp=Popen(['node','src/server.mjs'],cwd=root,env={**os.environ,'PORT':'0'},stdout=PIPE,text=True)
    try:
        remote=sp.stdout.readline().split()[-1]
        assert remote.startswith('http://127.0.0.1:')
        for url in [(root/'build/Agent-Message-Lab.html').as_uri(),remote]:
            for w in [1370,390]:
                smoke(b,url,w)
    finally:
        sp.terminate()
        sp.wait(timeout=10)
        b.close()

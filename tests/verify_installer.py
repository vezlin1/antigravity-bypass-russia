"""Check real installer selection using a fake downloader and a disposable prefix."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def verify_update(prefix, tools, asset):
    updater = prefix / 'ag-update'
    target = prefix / 'antigravity-bypass-russia'
    url = 'https://github.com/vezlin1/antigravity-bypass-russia/releases/'
    log = tools / 'requests'
    env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", AG_RELEASE='v3.10.0')
    old = b'#!/bin/sh\necho "antigravity-bypass-russia v3.9.9"\n'
    new = old.replace(b'3.9.9', b'3.10.0')
    target.write_bytes(old)
    (tools / 'binary').write_bytes(new)
    digest = hashlib.sha256(new).hexdigest()
    sums = tools / 'SHA256SUMS.txt'
    sums.write_text(f'{digest}  {asset}\n')
    (tools / 'curl').write_text(r'''#!/bin/bash
set -eu
cd "$(dirname "$0")"
while (( $# )); do
  case "$1" in
    https://*) url="$1" ;;
    -o) shift; output="$1" ;;
  esac
  shift
done
echo "$url" >> requests
case "$url" in
  */latest) printf '%s/tag/%s' "$(dirname "$url")" "$AG_RELEASE" ;;
  */SHA256SUMS.txt) cp SHA256SUMS.txt "$output" ;;
  */antigravity-bypass-linux-*) cp binary "$output" ;;
  *) exit 99 ;;
esac
''')

    def run(*args, ok=True):
        log.write_text('')
        result = subprocess.run([updater, *args], env=env, capture_output=True, timeout=10)
        assert (result.returncode == 0) == ok, (args, result)
        return log.read_text().splitlines()

    assert updater.read_bytes().startswith(
        b'#!/bin/bash\nset -euo pipefail\nRELEASES=https://github.com/vezlin1/antigravity-bypass-russia/releases\n'
    )
    assert run('--help') == []
    assert run('--check') == [url + 'latest']
    assert target.read_bytes() == old
    assert run('--rollback', ok=False) == []
    assert run('--unknown', ok=False) == []
    env['AG_RELEASE'] = 'not-a-version'
    assert run(ok=False) == [url + 'latest']
    env['AG_RELEASE'] = 'v3.10.0'
    (tools / 'binary').write_bytes(old)
    sums.write_text(f'{hashlib.sha256(old).hexdigest()}  {asset}\n')
    run(ok=False)
    assert target.read_bytes() == old
    sums.write_text(f'{digest}  {asset}\n')
    (tools / 'binary').write_bytes(new + b'exit 0\n')
    run(ok=False)
    assert target.read_bytes() == old
    (tools / 'binary').write_bytes(new)
    sums.write_text(f'{digest}  {asset}.deb\n')
    run(ok=False)
    assert target.read_bytes() == old
    sums.write_text(f'{digest}  {asset}\n')
    assert run() == [url + 'latest', url + 'download/v3.10.0/SHA256SUMS.txt',
                     url + 'download/v3.10.0/' + asset]
    assert (prefix / 'ag-bypass').read_bytes() == new
    assert run() == [url + 'latest']
    env['AG_RELEASE'] = 'v3.9.9'
    assert run() == [url + 'latest']
    assert target.read_bytes() == new
    assert run('--rollback') == []
    assert target.read_bytes() == old
    assert run('--rollback', ok=False) == []
    assert not list(prefix.glob('.ag-update.*'))
    print('PASS: update, checksum, version comparison and offline rollback', asset)

root = Path(__file__).resolve().parents[1]
bash = str(Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Git/bin/bash.exe') if os.name=='nt' else shutil.which('bash')
with tempfile.TemporaryDirectory(prefix='ag-installer-') as temporary:
    folder=Path(temporary); tools=folder/'tools';tools.mkdir()
    for system,arch,asset in [('Linux','x86_64','antigravity-bypass-linux-x64'),('Linux','aarch64','antigravity-bypass-linux-arm64'),('Darwin','arm64','antigravity-bypass-macos.sh'),('Darwin','x86_64','antigravity-bypass-macos.sh')]:
        (tools/'uname').write_text(f'#!/bin/sh\ncase "$1" in -s) echo {system};; -m) echo {arch};; esac\n',newline='\n')
        (tools/'curl').write_text('#!/bin/sh\nprintf "%s\\n" "$2" > "$AG_INSTALL_URL_LOG"\nprintf "#!/bin/sh\\nexit 0\\n" > "$4"\n',newline='\n')
        for path in tools.iterdir():path.chmod(0o755)
        prefix=folder/('installed '+system+'-'+arch);log=folder/'url.log'
        env=dict(os.environ,AG_BYPASS_INSTALL_DIR=prefix.as_posix(),AG_INSTALL_URL_LOG=log.as_posix())
        # A Windows drive colon is a PATH separator in Bash. Normalize paths
        # explicitly so mock tools also work when checkout and TEMP use different drives.
        invocation='''
tools="$1"
installer="$2"
if command -v cygpath >/dev/null 2>&1; then
  tools="$(cygpath -u -- "$tools")"
  installer="$(cygpath -u -- "$installer")"
  export AG_BYPASS_INSTALL_DIR="$(cygpath -u -- "$AG_BYPASS_INSTALL_DIR")"
  export AG_INSTALL_URL_LOG="$(cygpath -u -- "$AG_INSTALL_URL_LOG")"
fi
export PATH="$tools:$PATH"
exec bash "$installer"
'''
        result=subprocess.run([bash,'-c',invocation,'installer-test',tools.as_posix(),(root/'scripts/install.sh').as_posix()],env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=15)
        assert result.returncode==0,(result.stdout,result.stderr)
        assert log.read_text().strip()=='https://github.com/vezlin1/antigravity-bypass-russia/releases/latest/download/'+asset
        assert (prefix/'antigravity-bypass-russia').is_file() and (prefix/'ag-bypass').exists()
        assert (prefix/'ag-update').exists() == (system == 'Linux')
        if system == 'Linux' and sys.platform == 'linux':
            verify_update(prefix, tools, asset)
            (prefix/'ag-update').write_text('existing command')
            (tools/'binary').write_bytes(b'#!/bin/sh\nexit 0\n')
            subprocess.run([bash,'-c',invocation,'installer-test',tools.as_posix(),(root/'scripts/install.sh').as_posix()],env=env,capture_output=True,check=True,timeout=15)
            assert (prefix/'ag-update').read_text() == 'existing command'
        print('PASS: installer',system,arch,asset)

# -*- mode: python ; coding: utf-8 -*-


block_cipher = None


a = Analysis(
    ['C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\installer_agent.py'],
    pathex=[],
    binaries=[],
    datas=[('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\bin\\SIVA-Agent.exe', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\bin\\SIVA-Notifier.exe', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\bin\\SIVA-File-Scanner.exe', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\Enable-SIVA-ProcessAudit.ps1', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\Validate-SIVA-EventLogs.ps1', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\Install-SIVA-ContextMenu.ps1', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\Uninstall-SIVA-ContextMenu.ps1', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\build_assets\\installer\\siva-blue-logo.png', 'payload'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\build_assets\\installer\\siva-blue.ico', 'payload')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='SIVA-EDR-Agent-Windows-Setup_v1.0.0',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\build_assets\\SIVA.version.txt',
    uac_admin=True,
    icon=['C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\assets\\favicon-blue.ico'],
)

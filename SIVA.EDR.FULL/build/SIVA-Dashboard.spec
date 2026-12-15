# -*- mode: python ; coding: utf-8 -*-


block_cipher = None


a = Analysis(
    ['C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\dashboard.py'],
    pathex=['C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL'],
    binaries=[],
    datas=[('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\templates', 'templates'), ('C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\assets', 'assets')],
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
    name='SIVA-Dashboard',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\build_assets\\SIVA.version.txt',
    icon=['C:\\Users\\unam\\Desktop\\SIVA PROYECT\\SIVA.ALESTRA\\SIVA.EDR.FULL\\assets\\autorun.ico'],
)

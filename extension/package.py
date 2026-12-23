"""Build threat-model-<version>.vsix (no npm needed):  python3 extension/package.py"""
import json
import pathlib
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
manifest = json.loads((HERE / "package.json").read_text())
target = HERE / f"{manifest['name']}-{manifest['version']}.vsix"
vsix = f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="{manifest['name']}" Version="{manifest['version']}" Publisher="{manifest['publisher']}" />
    <DisplayName>{manifest['displayName']}</DisplayName>
    <Description xml:space="preserve">{manifest['description']}</Description>
    <Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="{manifest['engines']['vscode']}" /></Properties>
  </Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code" /></Installation>
  <Dependencies />
  <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" /></Assets>
</PackageManifest>
"""
types = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="json" ContentType="application/json" /><Default Extension="js" ContentType="application/javascript" />
  <Default Extension="css" ContentType="text/css" /><Default Extension="svg" ContentType="image/svg+xml" />
  <Default Extension="md" ContentType="text/markdown" /><Default Extension="vsixmanifest" ContentType="text/xml" />
</Types>
"""
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", types)
    z.writestr("extension.vsixmanifest", vsix)
    for name in ("package.json", "extension.js", "README.md", "lib", "media"):
        path = HERE / name
        for file in sorted(path.rglob("*")) if path.is_dir() else [path]:
            z.write(file, f"extension/{file.relative_to(HERE)}")
    # where the Python framework lives, so the installed copy can find it
    z.writestr("extension/home.json", json.dumps({"home": str(HERE.parent)}))
print(target)

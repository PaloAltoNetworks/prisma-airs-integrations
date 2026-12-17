#!/usr/bin/env python3
"""Builds the prisma-airs user-defined policy in the forms API Connect takes for the DataPower API Gateway.

export.xml is DataPower's own export of the policy's four objects (the assembly function prisma-airs_1.0.0, its assembly,
rule and GatewayScript action), made on DataPower Gateway for Developers 11.0.0.2sr2. DataPower exports only the files its
configuration names (airs-apic.js); the modules airs-apic.js loads with a relative require are added here, each listed in
<files> with DataPower's hash (base64 of SHA-1), so an import puts all four in a folder of the policy's own, named
after its objects as IBM names a policy's files (local:///<object name>/): local:///prisma-airs_1.0.0/, or for a
catalog-scoped build local:///<org>_<catalog>_udp-prisma-airs_1.0.0/, so the installs of two catalogs on one gateway
service never share files.

    python3 policy/build_udp.py <out folder> [--org ORG --catalog CATALOG]

It reads src/apic/airs-apic.js and airs-settings.js, src/gatewayscript/airs-core.js and airs-streams.js, and
policy/prisma-airs.yaml and export.xml (beside this script), and writes:
  prisma-airs_1.0.0.zip      the DataPower import zip (global-scoped: import it into the API Connect gateway's domain and
                             add the assembly function to the API Connect Gateway Service's user-defined policies)
  gateway-extension.zip      the same policy as a gateway extension (manifest type user-defined-policy: always global
                             scope), for apic gateway-extensions:create or Cloud Manager
  extension-parts/           what gateway-extension.zip holds, for a gateway service that has an extension already:
                             manifest.json (add its entry to yours) and prisma-airs_1.0.0.zip (add it as it is). That zip
                             has the same name as the import zip above, and is another file: IBM's policy layout
  with --org and --catalog, for a catalog-scoped policy instead:
  <org>_<catalog>_prisma-airs_1.0.0.zip   the import zip with the objects named <org>_<catalog>_udp-prisma-airs_1.0.0, as
                             IBM names a catalog-scoped policy's objects; and prisma-airs-policy.zip (prisma-airs.yaml, the
                             policy's description for API Manager: Catalog > Gateway services > View policies > Upload)
IBM's procedures: API Connect 10.0.8, "Defining, packaging, and publishing a global-scoped (catalog-scoped) policy for the
API Gateway" and "Gateway extensions manifest". Standard library only; the zips hold no .DS_Store or __MACOSX entries."""
import base64
import hashlib
import json
import pathlib
import re
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
FILES = ['airs-apic.js', 'airs-core.js', 'airs-streams.js', 'airs-settings.js']
SOURCE_DIR = 'local:///policy/prisma-airs/'      # where export.xml (DataPower's own export) names the script
NAME = 'prisma-airs_1.0.0'
OBJECT_NAME = re.compile(r'^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$')


def find(name):
    """A source file, in the package's layout (policy/ beside src/) or the source tree's (src/apic/udp/)."""
    for base in (HERE, HERE.parent / 'src' / 'apic', HERE.parent / 'src' / 'gatewayscript', HERE.parent,
                 HERE.parent.parent / 'gatewayscript'):
        if (base / name).is_file():
            return base / name
    sys.exit('%s not found next to %s' % (name, HERE))


def import_zip(out, name=NAME):
    xml = find('export.xml').read_text(encoding='utf-8')
    if name != NAME:
        # Every object carries the policy's name (IBM: "Use the same name for all of the objects")
        xml = xml.replace('"' + NAME, '"' + name).replace('>' + NAME, '>' + name)
    # The files in a folder named after the objects (IBM: local:///<udp-name>/...): the script's Source too.
    folder = 'local/%s/' % name
    if xml.count('<Source>' + SOURCE_DIR + 'airs-apic.js</Source>') != 1:
        sys.exit('export.xml names no script at %sairs-apic.js' % SOURCE_DIR)
    xml = xml.replace('<Source>' + SOURCE_DIR + 'airs-apic.js</Source>', '<Source>local:///%sairs-apic.js</Source>' % folder[len('local/'):])
    data = {n: find(n).read_bytes() for n in FILES}
    entries = ''.join('<file name="local:///%s%s" src="%s%s" location="local" hash="%s"/>'
                      % (folder[len('local/'):], n, folder, n, base64.b64encode(hashlib.sha1(data[n]).digest()).decode()) for n in FILES)
    xml, k = re.subn(r'<files>.*?</files>', '<files>' + entries + '</files>', xml, flags=re.S)
    if k != 1:
        sys.exit('export.xml has no <files> section')
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('export.xml', xml)
        for n in FILES:
            z.writestr(folder + n, data[n])
    return out


def info_only(yaml_text):
    """The policy's description with only its policy and info sections (all a global-scoped extension needs)."""
    keep, on = [], False
    for line in yaml_text.splitlines():
        top = re.match(r'^([A-Za-z$][\w-]*):', line)
        if top:
            on = top.group(1) in ('policy', 'info')
        if on:
            keep.append(line)
    return '\n'.join(keep).strip() + '\n'


def main(argv):
    args, opts, i = [], {}, 0
    while i < len(argv):
        if argv[i] in ('--org', '--catalog') and i + 1 < len(argv):
            opts[argv[i][2:]] = argv[i + 1]
            i += 2
            continue
        args.append(argv[i])
        i += 1
    if len(args) != 1 or (('org' in opts) != ('catalog' in opts)):
        sys.exit(__doc__)
    out = pathlib.Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    policy_yaml = find('prisma-airs.yaml').read_text(encoding='utf-8')
    if 'org' in opts:
        name = '%s_%s_udp-%s' % (opts['org'], opts['catalog'], NAME)
        if not OBJECT_NAME.match(name) or any(c.isupper() for c in name):
            sys.exit('the object name %s must be lowercase letters, digits, dots, hyphens and underscores, and start and end with a letter or a digit' % name)
        z = import_zip(out / ('%s_%s_%s.zip' % (opts['org'], opts['catalog'], NAME)), name)
        with zipfile.ZipFile(out / 'prisma-airs-policy.zip', 'w', zipfile.ZIP_DEFLATED) as p:
            p.writestr('prisma-airs.yaml', policy_yaml)
        print('catalog-scoped: %s (objects %s), prisma-airs-policy.zip' % (z.name, name))
        return
    z = import_zip(out / (NAME + '.zip'))
    # The gateway extension, as IBM's global-scoped Option B lays it out: the import zip renamed without its version under
    # implementation/, beside the policy's policy and info sections, in <policy>_<version>.zip, next to manifest.json.
    parts = out / 'extension-parts'
    parts.mkdir(exist_ok=True)
    inner = parts / (NAME + '.zip')
    with zipfile.ZipFile(inner, 'w', zipfile.ZIP_DEFLATED) as i:
        i.write(z, 'implementation/prisma-airs.zip')
        i.writestr('prisma-airs.yaml', info_only(policy_yaml))
    manifest = {'extension': {'files': [{'filename': NAME + '.zip', 'deploy': 'immediate', 'type': 'user-defined-policy'}]}}
    (parts / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    with zipfile.ZipFile(out / 'gateway-extension.zip', 'w', zipfile.ZIP_DEFLATED) as g:
        g.write(parts / 'manifest.json', 'manifest.json')
        g.write(inner, NAME + '.zip')
    print('global-scoped: %s, gateway-extension.zip, and its parts in extension-parts/' % z.name)


if __name__ == '__main__':
    main(sys.argv[1:])

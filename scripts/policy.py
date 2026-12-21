"""Ordered routing policy shared by the two client renderers."""

BLOCKS = (
    ('LAN', 'lan', 'DIRECT'),
    ('DNS GUARD', None, 'REJECT'),
    ('LOCAL NAMES', 'local-names', 'DIRECT'),
    ('PROTECTED', 'protected', 'PROXY'),
    ('REVIEWED DIRECT', 'reviewed-direct', 'DIRECT'),
    ('REGIONAL', 'regional', 'DIRECT'),
    ('DIRECT', 'direct', 'DIRECT'),
    ('PROXY', 'proxy', 'PROXY'),
    ('CHINA IP', 'china-ip', 'DIRECT'),
)


def source_blocks(conf, *, template_mode=False):
    result = {}
    for title, _, action in BLOCKS:
        start, end = f'# BEGIN {title}\n', f'# END {title}'
        if conf.count(start) != 1 or conf.count(end) != 1:
            raise ValueError(f'Missing/repeated policy block: {title}')
        rows = [line.strip() for line in conf.split(start)[1].split(end)[0].splitlines()
                if line.strip() and not line.lstrip().startswith('#')]
        static = title in ('LAN', 'DNS GUARD')
        if not rows or ((static or not template_mode) and any(
                len(row.split(',')) < 3 or row.split(',')[2] != action for row in rows)):
            raise ValueError(f'Unexpected block policy: {title}')
        result[title] = rows
    return result


def compile_blocks(template, groups):
    """Keep static LAN/port rules in the reviewed template, sort each dynamic layer once."""
    markers = {'LOCAL NAMES': 'LOCAL_NAME_RULES', 'PROTECTED': 'PROTECTED_RULES',
               'REVIEWED DIRECT': 'REVIEWED_DIRECT_RULES', 'REGIONAL': 'REGIONAL_RULES',
               'DIRECT': 'DIRECT_RULES', 'PROXY': 'PROXY_RULES', 'CHINA IP': 'IP_RULES'}
    result = {}
    for title, rows in source_blocks(template, template_mode=True).items():
        if title in markers:
            marker = markers[title]
            token = '{{' + marker + '}}'
            if rows != [token] or template.count(token) != 1:
                raise ValueError(f'Missing or repeated template token: {marker}')
            rows = [r.line(resolve=title == 'CHINA IP') for r in
                    sorted(groups[title], key=lambda r: (r.kind, r.value))]
            template = template.replace(token, '\n'.join(rows))
        result[title] = rows
    return result, template

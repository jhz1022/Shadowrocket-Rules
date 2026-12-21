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


def compact(groups):
    """Omit dynamic domain rows covered in full by a retained earlier layer.

    Never infer coverage from an IP result, a child domain or a later rule.
    Pinned policy remains visible. Recompute from the sources on every build.
    """
    exact, suffix, retained, omitted = {}, {}, {}, []
    for title, _, _ in BLOCKS:
        if title not in groups:
            continue
        if title == 'CHINA IP':
            retained[title] = groups[title]
            continue
        kept = []
        for rule in sorted(groups[title]):
            if title in ('REGIONAL', 'DIRECT', 'PROXY'):
                labels = rule.value.split('.')
                covers = [suffix[parent] for i in range(len(labels))
                          if (parent := '.'.join(labels[i:])) in suffix]
                if rule.kind == 'DOMAIN' and rule.value in exact:
                    covers.append(exact[rule.value])
                if covers:
                    _, source, cover = min(covers)
                    omitted.append({'layer': title, 'row': rule.line(),
                                    'cover_layer': source, 'cover': cover.line()})
                    continue
            kept.append(rule)
        retained[title] = kept
        if title != 'PROXY':
            for rule in kept:
                index = suffix if rule.kind == 'DOMAIN-SUFFIX' else exact
                index.setdefault(rule.value, (len(retained), title, rule))
    return retained, omitted


def compile_blocks(template, groups):
    """Keep static LAN/port rules in the reviewed template, sort each dynamic layer once."""
    markers = {'LOCAL NAMES': 'LOCAL_NAME_RULES', 'PROTECTED': 'PROTECTED_RULES',
               'REVIEWED DIRECT': 'REVIEWED_DIRECT_RULES', 'REGIONAL': 'REGIONAL_RULES',
               'DIRECT': 'DIRECT_RULES', 'PROXY': 'PROXY_RULES', 'CHINA IP': 'IP_RULES'}
    groups, omitted = compact(groups)
    result = {}
    for title, rows in source_blocks(template, template_mode=True).items():
        if title in markers:
            marker = markers[title]
            token = '{{' + marker + '}}'
            if rows != [token] or template.count(token) != 1:
                raise ValueError(f'Missing or repeated template token: {marker}')
            rows = [r.line(resolve=title == 'CHINA IP') for r in
                    (sorted(groups[title]) if title == 'CHINA IP' else groups[title])]
            template = template.replace(token, '\n'.join(rows))
        result[title] = rows
    return result, template, omitted

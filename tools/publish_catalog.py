#!/usr/bin/env python3
"""Publish independently reviewed catalog entries.

Publication is never automatic: a coordinator must supply a primary proposal,
an explicitly selected second review by a distinct reviewer, and their own
identity.  Only rows whose outcome is ``supported`` in both documents, whose
decisions match, and whose static anchors are validated against the pinned
inventory (and, when available, the pinned PE) can enter a catalog document.
This tool never writes into ``catalog/``; its output is a generated JSON under
``local-data/`` or a dry-run report on stdout.
"""

import argparse
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

# Allow import both as a script and through importlib from the test suite.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import review_schema as RS  # noqa: E402


CATALOG_SCHEMA_VERSION = 1


def _reviewer(doc, supplied, label, *, required=True):
    values = [value for value in (supplied, doc.get('reviewer')) if value is not None]
    if not values:
        if required:
            raise RS.ValidationError(f'{label} must be provided explicitly or in the document')
        return None
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise RS.ValidationError(f'{label} must be a non-empty string')
    names = {value.strip() for value in values}
    if len(names) != 1:
        raise RS.ValidationError(f'{label} disagrees with the document reviewer')
    return names.pop()


def _static_count(row):
    return sum(item['kind'] == 'static' for item in row['evidence'])


def _anchors(row, reviewer, digests, entry_va):
    """Exact anchors from one decision, tagged with their reviewer and PE digest."""
    result = []
    for item in row['evidence']:
        anchor = dict(item)
        anchor['reviewer'] = reviewer
        if item['kind'] == 'static':
            key = f'{entry_va:#x}:{item["va_start"]:#x}-{item["va_end"]:#x}'
            anchor['digest'] = digests.get(key)
        result.append(anchor)
    return result


def publish(proposal, second_review, *, coordinator, target, inventory, queue,
            primary_reviewer=None, second_reviewer=None, inventory_digest=None, pe=None,
            name_disagreement='skip', batch_source='queue', require_pe=True):
    """Build a catalog document from two independently selected decisions.

    ``pe`` is a pinned verifier exposing ``digest_va(start, end)`` (for example
    static_witness.PinnedPE).  Every static anchor must be verified by it when
    ``require_pe`` is set, so a published catalog never rests on an unverified
    range.  All reference objects are already loaded; no files are written.
    """
    if name_disagreement not in ('skip', 'category-only'):
        raise RS.ValidationError('invalid name_disagreement policy')
    if require_pe and pe is None:
        raise RS.ValidationError('publication requires a pinned PE verifier (--exe)')
    if not isinstance(coordinator, str) or not coordinator.strip():
        raise RS.ValidationError('coordinator is required for publication')

    primary = _reviewer(proposal, primary_reviewer, 'primary reviewer')
    secondary = _reviewer(second_review, second_reviewer, 'second reviewer', required=True)
    if primary == secondary:
        raise RS.ValidationError('the second reviewer must be a distinct person')
    if coordinator.strip() in (primary, secondary):
        raise RS.ValidationError('the coordinator must be distinct from both reviewers')

    reports = {
        'proposal': RS.validate_document(
            proposal, target=target, inventory=inventory, queue=queue,
            inventory_digest=inventory_digest, pe=pe),
        'second_review': RS.validate_document(
            second_review, target=target, inventory=inventory, queue=queue,
            inventory_digest=inventory_digest, pe=pe),
    }
    if proposal['batch_id'] != second_review['batch_id']:
        raise RS.ValidationError('the two decisions cover different batches')

    primary_rows = {row['entry_va']: row for row in RS.validate_structure(proposal)['rows']}
    secondary_rows = {row['entry_va']: row for row in RS.validate_structure(second_review)['rows']}
    if set(primary_rows) != set(secondary_rows):
        raise RS.ValidationError('the two decisions cover different entries')

    index = RS.PinIndex(inventory, target)
    entries, skipped = [], []
    name_disagreements = []
    for entry_va in sorted(primary_rows):
        first, other = primary_rows[entry_va], secondary_rows[entry_va]
        if first['outcome'] != 'supported':
            skipped.append({'entry_va': entry_va, 'reason': 'primary outcome is not supported'})
            continue
        if other['outcome'] != 'supported':
            skipped.append({'entry_va': entry_va, 'reason': 'second reviewer does not support'})
            continue
        differing = {key for key in ('category', 'name', 'origin', 'outcome')
                     if first[key] != other[key]}
        if differing - {'name'}:
            raise RS.ValidationError(
                f'independent decision mismatch at {entry_va:#x}: {sorted(differing)}')
        name = first['name']
        selection = None
        if differing == {'name'}:
            if first['category'] is None or name_disagreement != 'category-only':
                skipped.append({'entry_va': entry_va,
                                'reason': 'name disagreement; no explicit category-only selection'})
                continue
            name = None
            selection = {
                'primary_name': first['name'], 'second_name': other['name'],
                'resolution': 'category-only', 'coordinator': coordinator.strip(),
            }
            name_disagreements.append(entry_va)
        if first['category'] is None and name is None:
            skipped.append({'entry_va': entry_va, 'reason': 'no accepted category or name'})
            continue
        if not first['summary'].strip() or not first['limits'].strip():
            raise RS.ValidationError(f'published row at {entry_va:#x} needs summary and limits')
        if _static_count(first) < 1 or _static_count(other) < 1:
            skipped.append({'entry_va': entry_va,
                            'reason': 'each reviewer must supply a valid static range'})
            continue

        anchors = (_anchors(first, primary, reports['proposal']['static_digests'], entry_va)
                   + _anchors(other, secondary,
                              reports['second_review']['static_digests'], entry_va))
        record = {
            'entry_va': entry_va,
            'rva': index.entries[entry_va]['rva'],
            'category': first['category'],
            'name': name,
            'origin': first['origin'],
            'summary': first['summary'],
            'limits': first['limits'],
            'evidence': anchors,
            'evidence_digest': RS.digest(anchors),
            'reviewers': [primary, secondary],
        }
        if selection is not None:
            record['name_disagreement'] = selection
        entries.append(record)
    if not entries:
        raise RS.ValidationError('no independently supported entries to publish')

    catalog = {
        'schema_version': CATALOG_SCHEMA_VERSION,
        'kind': 'published_catalog',
        'target_id': target['target_id'],
        'executable_sha256': target['executable']['sha256'],
        'image_base': index.image_base,
        'inventory_sha256': inventory_digest or queue.get('inventory_sha256'),
        'batch_id': proposal['batch_id'],
        'batch_source': batch_source,
        'coordinator': coordinator.strip(),
        'reviewers': {'primary': primary, 'second': secondary},
        'source_documents': {
            'proposal': RS.document_digest(proposal),
            'second_review': RS.document_digest(second_review),
        },
        'entries': entries,
        'summary': {
            'published_entries': len(entries),
            'skipped_entries': len(skipped),
            'pe_verified': pe is not None,
            'name_disagreements_selected': len(name_disagreements),
        },
    }
    report = {
        'status': 'built',
        'output': None,
        'batch_id': catalog['batch_id'],
        'coordinator': catalog['coordinator'],
        'reviewers': catalog['reviewers'],
        'checks': {name: value['checks'] for name, value in reports.items()},
        'skipped': skipped,
        'name_disagreements': name_disagreements,
        'catalog': catalog,
    }
    return report


def atomic_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(RS.canonical_json(value))
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def _build_pe(executable_path, target):
    """Use the coordinator's pinned PE verifier when one is supplied."""
    if executable_path is None:
        return None
    try:
        from static_witness import PinnedPE
    except ImportError as exc:
        raise RS.ValidationError('static_witness.PinnedPE is required with --exe') from exc
    return PinnedPE.from_path(Path(executable_path), target)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proposal', type=Path, required=True)
    parser.add_argument('--second-review', type=Path, required=True,
                        help='explicitly selected independent review document')
    parser.add_argument('--coordinator', required=True, help='coordinator identity')
    parser.add_argument('--reviewer', help='primary reviewer (or take it from the document)')
    parser.add_argument('--second-reviewer', required=True,
                        help='identity of the explicitly selected second reviewer')
    parser.add_argument('--queue', type=Path, default=RS.DEFAULT_QUEUE)
    parser.add_argument('--batch-file', type=Path,
                        help='explicit queue-shaped or minimal discovery batch authorization')
    parser.add_argument('--name-disagreement', choices=('skip', 'category-only'), default='skip',
                        help='coordinator action when reviewers agree on category but not name')
    parser.add_argument('--inventory', type=Path, default=RS.DEFAULT_INVENTORY)
    parser.add_argument('--target', type=Path, default=RS.TARGET)
    parser.add_argument('--inventory-digest')
    parser.add_argument('--exe', type=Path, help='pinned executable for PE-backed range digests')
    parser.add_argument('--output', type=Path,
                        help='catalog JSON destination; omit for a dry-run report')
    args = parser.parse_args(argv)

    if args.output is not None:
        if args.exe is None:
            parser.error('--exe is required for any publication output')
        output = args.output.resolve()
        if (not output.is_relative_to(RS.LOCAL_DATA) or output.suffix != '.json'
                or output in {args.proposal.resolve(), args.second_review.resolve(),
                              args.inventory.resolve(), args.queue.resolve(),
                              args.target.resolve()}):
            parser.error('--output must be a distinct JSON file under local-data/')
    else:
        output = None
    try:
        proposal = RS.load_json(args.proposal)
        review = RS.load_json(args.second_review)
        target = RS.load_json(args.target)
        inventory = RS.load_json(args.inventory)
        queue = (RS.load_batch_authorization(args.batch_file) if args.batch_file
                 else RS.load_json(args.queue))
        pe = _build_pe(args.exe, target)
        report = publish(
            proposal, review, coordinator=args.coordinator, target=target,
            inventory=inventory, queue=queue, primary_reviewer=args.reviewer,
            second_reviewer=args.second_reviewer,
            inventory_digest=args.inventory_digest, pe=pe,
            name_disagreement=args.name_disagreement,
            batch_source='batch_file' if args.batch_file else 'queue',
            require_pe=output is not None)
        if output is not None:
            atomic_write(output, report['catalog'])
            report['status'] = 'published'
            report['output'] = str(output)
    except (ImportError, OSError, ValueError, KeyError, TypeError, RS.ValidationError) as exc:
        print(f'publish_catalog: {exc}', file=sys.stderr)
        return 1
    print(RS.canonical_json(report), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

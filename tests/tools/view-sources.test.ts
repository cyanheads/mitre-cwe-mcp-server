/**
 * @fileoverview Annual ranking, citation and diagram delivery through the catalog tools.
 * @module tests/tools/view-sources.test
 */
import { readFileSync } from 'node:fs';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { strToU8, zipSync } from 'fflate';
import { afterEach, expect, it } from 'vitest';
import { cweGetView } from '@/mcp-server/tools/definitions/cwe-get-view.tool.js';
import { cweGetWeakness } from '@/mcp-server/tools/definitions/cwe-get-weakness.tool.js';
import { disposeCatalogService, initCatalogService, SOURCE_URLS } from '@/services/index.js';
import { parseMarkdown, renderHtml, visibleText } from '../helpers/commonmark.js';

const xml = readFileSync(new URL('../fixtures/catalog/cwe-schema8.xml', import.meta.url), 'utf8');
const capec = readFileSync(
  new URL('../fixtures/catalog/capec-normalization.xml', import.meta.url),
  'utf8',
);

async function load(views = '', diagram = '') {
  const source = xml
    .replace('</Views>', `${views}</Views>`)
    .replace('<Weakness ID="1209"', `<Weakness ID="1209" Diagram="${diagram}"`);
  await initCatalogService({
    request: async (url) => {
      if (url === SOURCE_URLS.cwe) return new Response(zipSync({ 'cwe.xml': strToU8(source) }));
      if (url === SOURCE_URLS.capec) return new Response(capec);
      throw new Error(`Unexpected URL ${url}`);
    },
    clock: { now: () => 0, schedule: () => ({ cancel() {} }) },
    context: createMockContext(),
  });
}
afterEach(disposeCatalogService);

function view(id: number, year: number, ids: number[]) {
  const members = ids.map((n) => `<Has_Member CWE_ID="${n}" View_ID="${id}"/>`).join('');
  return `<View ID="${id}" Name="Weaknesses in the ${year} CWE Top 25 Most Dangerous Software Weaknesses" Type="Explicit" Status="Stable"><Members>${members}</Members><References><Reference External_Reference_ID="REF-8" Section="3"/><Reference External_Reference_ID="REF-999"/></References></View>`;
}
const markdown = (wire: Awaited<ReturnType<typeof runToolContract>>) =>
  wire.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('\n');

it('keeps direct member order, including unresolved members, and binds cursors to the view', async () => {
  await load(view(1435, 2025, [79, 1209, 89]));
  const first = await runToolContract(cweGetView, { id: 'CWE-1435', limit: 2 });
  const { pagination } = cweGetView.output.parse(first.structuredContent);
  expect(first.structuredContent).toMatchObject({
    members: [{ id: 'CWE-79' }, { id: 'CWE-1209', name: 'Schema eight weakness' }],
    pagination: { total: 3, shown: 2, hasMore: true },
  });
  expect(visibleText(markdown(first))).toMatch(/CWE-79.*CWE-1209/);
  const next = { limit: 2, cursor: pagination.nextCursor };
  const last = await runToolContract(cweGetView, { ...next, id: '1435' });
  expect(last.structuredContent).toMatchObject({
    members: [{ id: 'CWE-89' }],
    pagination: { shown: 1, hasMore: false },
  });
  const invalid = await runToolContract(cweGetView, { ...next, id: '1000' });
  expect(invalid.structuredContent).toMatchObject({
    error: {
      data: {
        reason: 'invalid_cursor',
        recovery: { hint: expect.stringContaining('without cursor') },
      },
    },
  });
  expect(markdown(invalid)).toContain('without cursor');
});

// Source membership order from MITRE CWE 5.1, independent of the annual HTML tables.
const lists = [
  {
    year: 2019,
    id: 1200,
    ids: [
      119, 79, 20, 200, 125, 89, 416, 190, 352, 22, 78, 787, 287, 476, 732, 434, 611, 94, 798, 400,
      772, 426, 502, 269, 295,
    ],
  },
  {
    year: 2020,
    id: 1350,
    ids: [
      79, 787, 20, 125, 119, 89, 200, 416, 352, 78, 190, 22, 476, 287, 434, 732, 94, 522, 611, 798,
      502, 269, 400, 306, 862,
    ],
  },
  {
    year: 2021,
    id: 1337,
    ids: [
      787, 79, 125, 20, 78, 89, 416, 22, 352, 434, 306, 190, 502, 287, 476, 798, 119, 862, 276, 200,
      522, 732, 611, 918, 77,
    ],
  },
  {
    year: 2022,
    id: 1387,
    ids: [
      787, 79, 89, 20, 125, 78, 416, 22, 352, 434, 476, 502, 190, 287, 798, 862, 77, 306, 119, 276,
      918, 362, 400, 611, 94,
    ],
  },
  {
    year: 2023,
    id: 1425,
    ids: [
      787, 79, 89, 416, 78, 20, 125, 22, 352, 434, 862, 476, 287, 190, 502, 77, 119, 798, 918, 306,
      362, 269, 94, 863, 276,
    ],
  },
  {
    year: 2024,
    id: 1430,
    ids: [
      79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200, 863, 918, 119,
      476, 798, 190, 400, 306,
    ],
  },
  {
    year: 2025,
    id: 1435,
    ids: [
      79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502, 122, 863, 20, 284, 200,
      306, 918, 77, 639, 770,
    ],
  },
  {
    year: 2026,
    id: 1477,
    ids: [
      79, 78, 89, 306, 284, 94, 22, 502, 416, 862, 20, 787, 918, 287, 434, 122, 288, 269, 121, 125,
      200, 863, 693, 77, 98,
    ],
  },
];

it.each(lists)(
  'preserves $year ranks, sources and citations across page boundaries',
  async ({ id, year, ids }) => {
    await load(view(id, year, ids));
    let cursor: string | undefined;
    const ranks = [];
    do {
      const wire = await runToolContract(cweGetView, { id: `cwe_${id}`, limit: 9, cursor });
      const page = cweGetView.output.parse(wire.structuredContent);
      const visible = visibleText(markdown(wire));
      const file = year >= 2023 && year <= 2025 ? 'top25_list' : 'cwe_top25';
      const url = `https://cwe.mitre.org/top25/archive/${year}/${year}_${file}.html`;
      expect(page).toMatchObject({
        rankingSourceUrl: url,
        references: [
          {
            id: 'REF-8',
            section: '3',
            altUrl: 'https://example.test/alt_a?q=1&b=2',
            mediaTypes: ['Video', 'Text'],
          },
          { id: 'REF-999' },
        ],
      });
      expect(visible).toContain(url);
      expect(visible).toContain('https://example.test/alt_a?q=1&b=2');
      expect(visible).toContain('REF-999');
      for (const member of page.members) {
        expect(member).toMatchObject({
          id: `CWE-${ids[ranks.length]}`,
          ranking: { rank: ranks.length + 1 },
        });
        expect(visible).toContain(`rank ${ranks.length + 1} score`);
        ranks.push(member.ranking);
      }
      cursor = page.pagination.nextCursor;
    } while (cursor);
    expect(ranks).toHaveLength(25);
    if (year === 2019) {
      expect(ranks.slice(19, 21)).toEqual([
        { rank: 20, score: 5.04 },
        { rank: 21, score: 5.04 },
      ]);
    }
    if (year === 2025) {
      expect(ranks[0]).toEqual({ rank: 1, score: 60.38, kevCount: 7, rankChange: 0 });
      expect(ranks[10]).toEqual({ rank: 11, score: 6.96, kevCount: 0, rankChange: 'N/A' });
    }
    if (year === 2026) {
      expect(ranks[0]).toEqual({
        rank: 1,
        score: 44.24,
        cveCount: 7945,
        kevCount: 3,
        averageCvss: 6.11,
        averageEpssPercent: 0.32,
      });
    }
  },
);

it('matches reordered IDs and withholds figures on duplicate, missing or unfamiliar members and future lists', async () => {
  const ids = lists[0]!.ids;
  for (const members of [
    ids.toReversed(),
    [79, ...ids.slice(1)],
    ids.slice(1),
    [999, ...ids.slice(1)],
  ]) {
    await load(view(1200, 2019, members));
    const wire = await runToolContract(cweGetView, { id: '1200', limit: 101 });
    const page = cweGetView.output.parse(wire.structuredContent);
    expect(page.members.map((m) => m.id)).toEqual(members.map((n) => `CWE-${n}`));
    if (members[0] === 295) {
      expect(page.members[0]?.ranking).toEqual({ rank: 25, score: 4.06 });
    } else {
      expect(page).not.toHaveProperty('rankingSourceUrl');
      expect(page.members.every((m) => !m.ranking)).toBe(true);
      expect(visibleText(markdown(wire))).toMatch(/capped at 100.*ranking/i);
    }
    await disposeCatalogService();
  }
  await load(view(2001, 2027, []) + view(9000, 2011, [79]).replace('CWE Top', 'CWE/SANS Top'));
  const future = await runToolContract(cweGetView, { id: '2001' });
  expect(future.structuredContent).toMatchObject({
    members: [],
    notice: expect.stringMatching(/ranking/i),
  });
  expect(markdown(future)).toMatch(/ranking/i);
  for (const id of ['9000', '1000', '99999']) {
    const wire = await runToolContract(cweGetView, { id });
    expect(wire.structuredContent).not.toHaveProperty('notice');
    expect(markdown(wire)).not.toContain('ranking');
    if (id !== '9000') expect(wire.structuredContent).not.toHaveProperty('references');
  }
});

it.each(lists)(
  'withholds the $year table when the catalog names a different year',
  async ({ id, year, ids }) => {
    await load(view(id, year + 1, ids));
    const wire = await runToolContract(cweGetView, { id: String(id), limit: 101 });
    const page = cweGetView.output.parse(wire.structuredContent);
    expect(page.members.map((member) => member.id)).toEqual(ids.map((n) => `CWE-${n}`));
    expect(page.members.every((member) => member.ranking === undefined)).toBe(true);
    expect(page).not.toHaveProperty('rankingSourceUrl');
    expect(wire.structuredContent).toHaveProperty(
      'notice',
      expect.stringMatching(/capped at 100.*ranking/i),
    );
    expect(visibleText(markdown(wire))).toMatch(/capped at 100.*ranking/i);
    expect(markdown(wire)).not.toContain('rankingSourceUrl');
  },
);

it('returns only selected weakness diagrams and renders their destinations as images', async () => {
  await load('', '/data/images/CWE-1209-Diagram.png?a=1&amp;b=2');
  const url = 'https://cwe.mitre.org/data/images/CWE-1209-Diagram.png?a=1&b=2';
  for (const sections of [undefined, ['summary'], ['relations'], []]) {
    const result = await runToolContract(cweGetWeakness, { ids: ['1209', '1461'], sections });
    const { entries } = cweGetWeakness.output.parse(result.structuredContent);
    const source = markdown(result);
    if (!sections || sections.includes('summary')) {
      expect(entries[0]).toHaveProperty('diagramUrl', url);
      expect(visibleText(source)).toContain(url);
      expect(renderHtml(source)).toContain(`<img src="${url.replaceAll('&', '&amp;')}"`);
    } else {
      expect(entries[0]).not.toHaveProperty('diagramUrl');
      expect(source).not.toContain('diagramUrl');
    }
    expect(entries[1]).not.toHaveProperty('diagramUrl');
  }
});

it.each(['javascript:alert(1)', '//elsewhere.test/other.png', 'data:image/png;base64,xyz'])(
  'does not activate %s as an image',
  async (diagram) => {
    await load('', diagram);
    const wire = await runToolContract(cweGetWeakness, { ids: ['1209'], sections: ['summary'] });
    expect(cweGetWeakness.output.parse(wire.structuredContent).entries[0]).not.toHaveProperty(
      'diagramUrl',
    );
    expect(parseMarkdown(markdown(wire)).nodes).not.toContain('image');
  },
);

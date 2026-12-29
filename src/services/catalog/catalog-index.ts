/**
 * @fileoverview Immutable catalog snapshots, crosswalk indexes, and local filtering.
 * @module services/catalog/catalog-index
 */
import { validationError } from '@cyanheads/mcp-ts-core/errors';
import {
  aliasMatcher,
  closedCompounds,
  foldTypography,
  labelTokenMatcher,
  spellingMatcher,
  tokenMatcher,
} from './search-matcher.js';
import type {
  AttackPattern,
  CapecCatalog,
  CapecGrouping,
  CapecMember,
  CapecRecord,
  CatalogHealth,
  CatalogSnapshot,
  CweCatalog,
  Member,
  SearchAliases,
  SearchText,
  TaxonomyMapping,
  Weakness,
} from './types.js';
import { compileViewFilter } from './view-filter.js';
import { collapse } from './xml-normalization.js';

/** Hide mutable Map methods, including from JavaScript consumers. */
function readonlyMap<K, V>(source: ReadonlyMap<K, V>): ReadonlyMap<K, V> {
  const copy = new Map(source);
  const result: ReadonlyMap<K, V> = {
    get size() {
      return copy.size;
    },
    get: (key) => copy.get(key),
    has: (key) => copy.has(key),
    entries: () => copy.entries(),
    keys: () => copy.keys(),
    values: () => copy.values(),
    [Symbol.iterator]: () => copy[Symbol.iterator](),
    forEach(callback, thisArg) {
      copy.forEach((value, key) => {
        callback.call(thisArg, value, key, result);
      });
    },
  };
  return Object.freeze(result);
}
function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}
/** Freeze every list before hiding the map's mutators. */
function readonlyLists<K>(source: Map<K, string[]>): ReadonlyMap<K, readonly string[]> {
  for (const values of source.values()) Object.freeze(values);
  return readonlyMap(source);
}
function append(map: Map<string, string[]>, key: string, value: string): void {
  const values = map.get(key);
  if (values) {
    if (!values.includes(value)) values.push(value);
  } else map.set(key, [value]);
}
/** Resolve the name against the current catalog, which can replace a previously loaded target. */
function withName<T extends { id: string; name?: string }>(
  related: T,
  records: ReadonlyMap<string, { name: string }>,
) {
  const record = records.get(related.id);
  const { name: _previousName, ...relation } = related;
  return { ...relation, ...(record ? { name: record.name } : {}) };
}
const PLATFORM_VOCABULARY = {
  language: 'languages',
  technology: 'technologies',
  OS: 'operatingSystems',
  architecture: 'architectures',
} as const satisfies Record<NonNullable<Weakness['platforms']>[number]['kind'], string>;

/** Build replacement indexes before publication; never mutate an existing snapshot. */
export function buildCatalogSnapshot(
  cwe: CweCatalog,
  capec: CapecCatalog,
  health: { cwe: CatalogHealth; capec: CatalogHealth },
  loadedAt: string,
): CatalogSnapshot {
  const hydrate = (member: Member): Member => {
    const entry = cwe.weaknesses.get(member.id);
    const view = cwe.views.get(member.id);
    return {
      ...member,
      ...(entry
        ? {
            name: entry.name,
            type: entry.type,
            status: entry.status,
            ...(entry.abstraction ? { abstraction: entry.abstraction } : {}),
          }
        : view
          ? { name: view.name, type: 'view', status: view.status }
          : {}),
    };
  };
  const weaknesses = new Map<string, Weakness>();
  const attackPatterns = new Map<string, AttackPattern>();
  const attackPatternsByWeakness = new Map<string, string[]>();
  const childrenByView = new Map<string, Map<string, string[]>>();
  const vocabulary = new Map<string, string[]>();
  const addVocabulary = (key: string, values: readonly (string | undefined)[]) => {
    for (const value of values) if (value !== undefined) append(vocabulary, key, value);
  };
  const categoryStatuses = new Set<string>();
  const addChild = (viewId: string, parent: string, child: string) => {
    let view = childrenByView.get(viewId);
    if (!view) {
      view = new Map();
      childrenByView.set(viewId, view);
    }
    append(view, parent, child);
  };
  for (const [id, source] of cwe.weaknesses) {
    const mappingNotes = source.mappingNotes;
    const entry: Weakness = {
      ...source,
      ...(mappingNotes?.suggestions
        ? {
            mappingNotes: {
              ...mappingNotes,
              suggestions: mappingNotes.suggestions.map((suggestion) =>
                withName(suggestion, cwe.weaknesses),
              ),
            },
          }
        : {}),
      ...(source.members ? { members: source.members.map(hydrate) } : {}),
      ...(source.relatedWeaknesses
        ? {
            relatedWeaknesses: source.relatedWeaknesses.map((related) =>
              withName(related, cwe.weaknesses),
            ),
          }
        : {}),
      ...(source.relatedAttackPatterns
        ? {
            relatedAttackPatterns: source.relatedAttackPatterns.map((related) =>
              withName(related, capec.attackPatterns),
            ),
          }
        : {}),
    };
    weaknesses.set(id, freeze(entry));
    if (entry.type === 'weakness') {
      addVocabulary('cweStatuses', [entry.status]);
      addVocabulary('cweAbstractions', [entry.abstraction]);
      addVocabulary('cweMappingUsages', [entry.mappingNotes?.usage]);
      addVocabulary(
        'cweTaxonomyNames',
        entry.taxonomyMappings?.map((mapping) => mapping.taxonomy) ?? [],
      );
    } else categoryStatuses.add(entry.status);
    addVocabulary('consequenceImpacts', entry.consequences?.flatMap((item) => item.impacts) ?? []);
    addVocabulary('mitigationPhases', entry.mitigations?.flatMap((item) => item.phases) ?? []);
    addVocabulary(
      'exampleLanguages',
      entry.examples?.flatMap((example) =>
        example.blocks.flatMap((block) => (block.kind === 'code' ? [block.language] : [])),
      ) ?? [],
    );
    for (const platform of entry.platforms ?? [])
      addVocabulary(PLATFORM_VOCABULARY[platform.kind], [platform.name, platform.class]);
    for (const relation of entry.relatedWeaknesses ?? []) {
      addVocabulary('relationshipNatures', [relation.nature]);
      if (relation.nature === 'ChildOf') addChild(relation.viewId, relation.id, entry.id);
    }
    for (const member of entry.members ?? []) addChild(member.viewId, entry.id, member.id);
  }
  // Statuses only organizational records carry resolve as filter values but are never listed.
  const weaknessStatuses = vocabulary.get('cweStatuses') ?? [];
  addVocabulary(
    CATEGORY_ONLY_STATUSES,
    [...categoryStatuses].filter((status) => !weaknessStatuses.includes(status)),
  );
  const capecChildren = new Map<string, Set<AttackPattern>>();
  for (const source of capec.attackPatterns.values()) {
    for (const { id, nature } of source.relatedAttackPatterns ?? []) {
      if (nature !== 'ChildOf' || !capec.attackPatterns.has(id)) continue;
      const children = capecChildren.get(id);
      if (children) children.add(source);
      else capecChildren.set(id, new Set([source]));
    }
  }
  for (const [id, source] of capec.attackPatterns) {
    const children = capecChildren.get(id);
    const entry: AttackPattern = {
      ...source,
      ...(children
        ? {
            childAttackPatterns: [...children]
              .sort(compareIds)
              .map(({ id, name, abstraction, status }) => ({ id, name, abstraction, status })),
          }
        : {}),
      ...(source.relatedWeaknesses
        ? {
            relatedWeaknesses: source.relatedWeaknesses.map((related) => {
              append(attackPatternsByWeakness, related.id, source.id);
              return withName(related, cwe.weaknesses);
            }),
          }
        : {}),
      ...(source.relatedAttackPatterns
        ? {
            relatedAttackPatterns: source.relatedAttackPatterns.map((related) =>
              withName(related, capec.attackPatterns),
            ),
          }
        : {}),
    };
    attackPatterns.set(id, freeze(entry));
    addVocabulary('capecStatuses', [entry.status]);
    addVocabulary('capecAbstractions', [entry.abstraction]);
    addVocabulary('capecSeverities', [entry.typicalSeverity]);
    addVocabulary('capecLikelihoods', [entry.likelihoodOfAttack]);
    addVocabulary(
      'relationshipNatures',
      entry.relatedAttackPatterns?.map((item) => item.nature) ?? [],
    );
  }
  const views = new Map(
    [...cwe.views].map(([id, view]) => {
      for (const member of view.members) addChild(member.viewId, view.id, member.id);
      return [id, freeze({ ...view, members: view.members.map(hydrate) })] as const;
    }),
  );
  const capecRecord = (id: string): CapecRecord | undefined =>
    capec.attackPatterns.get(id) ?? capec.categories.get(id) ?? capec.views.get(id);
  const hydrateCapec = (member: CapecMember): CapecMember => {
    const record = capecRecord(member.id);
    return {
      ...member,
      ...(record
        ? {
            name: record.name,
            type: record.type,
            status: record.status,
            ...(record.type === 'attack_pattern' ? { abstraction: record.abstraction } : {}),
          }
        : {}),
    };
  };
  const capecGroupings = (source: ReadonlyMap<string, CapecGrouping>) =>
    readonlyMap(
      new Map(
        [...source].map(([id, entry]) => [
          id,
          freeze({
            ...entry,
            ...(entry.members ? { members: entry.members.map(hydrateCapec) } : {}),
          }),
        ]),
      ),
    );
  for (const values of vocabulary.values()) values.sort((a, b) => a.localeCompare(b, 'en'));
  const frozenTexts = (texts: ReadonlyMap<string, SearchText>) =>
    readonlyMap(new Map([...texts].map(([id, text]) => [id, freeze({ ...text })])));
  return freeze({
    cwe: {
      version: cwe.version,
      date: cwe.date,
      weaknesses: readonlyMap(weaknesses),
      views: readonlyMap(views),
      searchText: frozenTexts(cwe.searchText),
    },
    capec: {
      version: capec.version,
      date: capec.date,
      attackPatterns: readonlyMap(attackPatterns),
      categories: capecGroupings(capec.categories),
      views: capecGroupings(capec.views),
      searchText: frozenTexts(capec.searchText),
    },
    provenance: {
      cweVersion: cwe.version,
      cweDate: cwe.date,
      capecVersion: capec.version,
      capecDate: capec.date,
      loadedAt,
    },
    health: { cwe: freeze({ ...health.cwe }), capec: freeze({ ...health.capec }) },
    searchAliases: {
      cwe: indexSearchAliases(weaknesses, cwe.searchText, 'cwe'),
      capec: indexSearchAliases(attackPatterns, capec.searchText, 'capec'),
    },
    attackPatternsByWeakness: readonlyLists(attackPatternsByWeakness),
    childrenByView: readonlyMap(
      new Map([...childrenByView].map(([view, entries]) => [view, readonlyLists(entries)])),
    ),
    vocabulary: readonlyLists(vocabulary),
  });
}

/** The `cwe_list_reference` topics that list loaded vocabulary, and the vocabulary keys of each. */
export const REFERENCE_VOCABULARIES = {
  abstraction_levels: ['cweAbstractions', 'capecAbstractions'],
  mitigation_phases: ['mitigationPhases'],
  platforms: ['languages', 'technologies', 'operatingSystems', 'architectures', 'exampleLanguages'],
  relationship_natures: ['relationshipNatures'],
  filter_values: [
    'consequenceImpacts',
    'cweStatuses',
    'cweMappingUsages',
    'cweTaxonomyNames',
    'capecStatuses',
    'capecSeverities',
    'capecLikelihoods',
  ],
} as const satisfies Record<string, readonly string[]>;
/** A loaded vocabulary that a reference topic lists. */
export type VocabularyKey =
  (typeof REFERENCE_VOCABULARIES)[keyof typeof REFERENCE_VOCABULARIES][number];
/** The unlisted vocabulary of CWE statuses that categories or groupings alone carry. */
const CATEGORY_ONLY_STATUSES = 'cweCategoryOnlyStatuses';
/** Vocabularies this short are listed in full in an `unknown_filter` message. */
const LISTED_VOCABULARY = 10;

function exactKey(value: string): string {
  return foldTypography(value.toLowerCase());
}

/**
 * Resolve a dynamic filter without broadening it. An unknown value names the field and the value,
 * and lists a short vocabulary or names the reference topic that lists a longer one.
 */
export function resolveVocabulary(
  snapshot: CatalogSnapshot,
  key: VocabularyKey,
  field: string,
  value: string,
): string {
  const normalized = exactKey(value.trim());
  const supported = snapshot.vocabulary.get(key) ?? [];
  const match = supported.find((item) => exactKey(item) === normalized);
  if (match !== undefined) return match;
  const listed = supported.length <= LISTED_VOCABULARY;
  const terms = tokens(value);
  const candidates =
    listed || !terms.length
      ? []
      : supported.filter((label) => terms.every(labelTokenMatcher(label)));
  const matching =
    candidates.length && candidates.length <= LISTED_VOCABULARY ? candidates : undefined;
  const topic = Object.entries(REFERENCE_VOCABULARIES).find(([, keys]) =>
    (keys as readonly string[]).includes(key),
  )?.[0];
  throw validationError(
    `Unknown ${field} "${value}"; ${
      listed
        ? `supported values: ${supported.length ? supported.join(', ') : 'none in the loaded catalog'}.`
        : matching
          ? `matching values: ${matching.join(', ')}. cwe_list_reference topic ${topic} lists all supported values.`
          : `cwe_list_reference topic ${topic} lists the supported values.`
    }`,
    {
      reason: 'unknown_filter',
      retryable: false,
      field,
      value,
      ...(listed ? { supported } : {}),
      ...(matching ? { matching } : {}),
    },
  );
}

/** CWE statuses that occur only on categories or groupings, which weakness search never matches. */
export function categoryOnlyStatuses(snapshot: CatalogSnapshot): readonly string[] {
  return snapshot.vocabulary.get(CATEGORY_ONLY_STATUSES) ?? [];
}

/**
 * Resolve a CWE status filter. A status that only organizational records carry is accepted, since
 * weakness search excludes them and an empty result is correct, but it is never listed, so an
 * unknown status lists only the statuses weaknesses carry.
 */
export function resolveWeaknessStatus(snapshot: CatalogSnapshot, value: string): string {
  const normalized = exactKey(value.trim());
  return (
    categoryOnlyStatuses(snapshot).find((status) => exactKey(status) === normalized) ??
    resolveVocabulary(snapshot, 'cweStatuses', 'status', value)
  );
}

/** Why a CWE ID cannot scope by view: the record family it names, or its absence. */
export function nonViewSentence(snapshot: CatalogSnapshot, viewId: string): string {
  const type = snapshot.cwe.weaknesses.get(viewId)?.type;
  return type
    ? `viewId ${viewId} is a ${type}, not a CWE view.`
    : `viewId ${viewId} is not a CWE view in the loaded catalog.`;
}

/**
 * A view's weaknesses: its source-recorded, same-view membership closure (with cycle protection),
 * plus every weakness its source filter selects. A filter with a part outside the supported shapes
 * selects none.
 */
export function weaknessesInView(snapshot: CatalogSnapshot, viewId: string): ReadonlySet<string> {
  const view = snapshot.cwe.views.get(viewId);
  if (!view)
    throw validationError(nonViewSentence(snapshot, viewId), {
      reason: 'unknown_filter',
      retryable: false,
      field: 'viewId',
      value: viewId,
    });
  const links = snapshot.childrenByView.get(viewId);
  const visited = new Set<string>();
  const pending = [
    ...view.members.filter((member) => member.viewId === viewId).map((member) => member.id),
    ...(links?.get(viewId) ?? []),
  ];
  const result = new Set<string>();
  while (pending.length) {
    const id = pending.pop() as string;
    if (visited.has(id)) continue;
    visited.add(id);
    if (snapshot.cwe.weaknesses.get(id)?.type === 'weakness') result.add(id);
    pending.push(...(links?.get(id) ?? []));
  }
  const filter =
    view.filterDefinition === undefined ? undefined : compileViewFilter(view.filterDefinition);
  if (filter)
    for (const entry of snapshot.cwe.weaknesses.values())
      if (entry.type === 'weakness' && filter(entry)) result.add(entry.id);
  return result;
}

/** Local CWE filters, applied before full-result sorting and pagination. */
export interface WeaknessFilters {
  abstraction?: string;
  consequenceImpact?: string;
  filter?: string;
  language?: string;
  mappingUsage?: string;
  observedCveId?: string;
  status?: string;
  taxonomyEntryId?: string;
  taxonomyName?: string;
  technology?: string;
  viewId?: string;
}
/** Local CAPEC filters, with inactive records excluded unless explicitly requested. */
export interface AttackPatternFilters {
  abstraction?: string;
  attackTechniqueId?: string;
  cweId?: string;
  filter?: string;
  includeInactive?: boolean;
  likelihood?: string;
  severity?: string;
}

function compareIds(a: { id: string }, b: { id: string }): number {
  return Number(a.id.replace(/^\D+/, '')) - Number(b.id.replace(/^\D+/, ''));
}
function tokens(filter: string | undefined): string[] {
  return filter?.trim().toLowerCase().split(/\s+/).filter(Boolean) ?? [];
}

/** The name and each alternate term independently qualify for the highest search tier. */
function searchTitles(name: string, text: SearchText): string[] {
  return [name, ...(text.alternateTerms ?? [])];
}

/** Precompute aliases without storing mutable sets on the published snapshot. */
function indexSearchAliases(
  records: ReadonlyMap<string, { name: string }>,
  texts: ReadonlyMap<string, SearchText>,
  catalog: 'cwe' | 'capec',
): ReadonlyMap<string, SearchAliases> {
  const index = new Map<string, SearchAliases>();
  for (const [id, entry] of records) {
    const text = texts.get(id);
    if (!text) continue;
    const titles = searchTitles(entry.name, text).map((title) => ({
      text: title,
      aliases: closedCompounds(title),
    }));
    const description = closedCompounds(text.description);
    const primary = new Set(description);
    for (const { aliases } of titles) for (const alias of aliases) primary.add(alias);
    if (catalog === 'cwe' && text.extendedDescription)
      for (const alias of closedCompounds(text.extendedDescription)) primary.add(alias);
    const supporting = closedCompounds(supportingText(text, catalog) ?? '');
    if (primary.size || supporting.size)
      index.set(
        id,
        freeze({
          primary: aliasMatcher(primary),
          supporting: aliasMatcher(supporting),
          description: aliasMatcher(description),
          titles: titles.map(({ text, aliases }) => ({
            text,
            hasAlias: aliasMatcher(aliases),
          })),
        }),
      );
  }
  return readonlyMap(index);
}
/** A record's plain-text search projection, which every searched record has. */
function projection(entry: { id: string }, texts: ReadonlyMap<string, SearchText>): SearchText {
  const text = texts.get(entry.id);
  if (!text) throw new Error(`No search projection exists for ${entry.id}.`);
  return text;
}
/**
 * CWE's extended description has always counted in literal ranking. CAPEC's extended
 * description and CWE's additional prose only participate when the original fields miss.
 */
function supportingText(text: SearchText, catalog: 'cwe' | 'capec'): string | undefined {
  return catalog === 'cwe' ? text.supportingText : text.extendedDescription;
}

function primaryText(name: string, text: SearchText, catalog: 'cwe' | 'capec'): string {
  const fields = searchTitles(name, text);
  fields.push(text.description);
  if (catalog === 'cwe' && text.extendedDescription) fields.push(text.extendedDescription);
  return fields.join('\n');
}

/** Resolve original matches before retries so neither a late literal nor a spelling can change tier. */
function matchTier(
  entry: { id: string; name: string },
  snapshot: CatalogSnapshot,
  filterTokens: readonly string[],
  catalog: 'cwe' | 'capec',
): number | undefined {
  if (!filterTokens.length) return 0;
  const text = projection(entry, snapshot[catalog].searchText);
  const aliases = snapshot.searchAliases[catalog].get(entry.id);
  const primary = primaryText(entry.name, text, catalog);
  const supporting = supportingText(text, catalog);
  const literal = tokenMatcher(primary);
  const extra = supporting ? tokenMatcher(supporting) : undefined;
  let usesAlias = false;
  let usesSupporting = false;
  let retry = false;
  for (const token of filterTokens) {
    if (literal(token)) continue;
    if (aliases?.primary(token)) usesAlias = true;
    else if (extra?.(token) || aliases?.supporting(token)) usesSupporting = true;
    else {
      retry = true;
      break;
    }
  }
  const lastTier = catalog === 'capec' ? 3 : 2;
  if (retry) {
    const has = spellingMatcher(primary, aliases?.primary);
    const late = supporting ? spellingMatcher(supporting, aliases?.supporting) : undefined;
    usesSupporting = false;
    for (const token of filterTokens) {
      if (has(token)) continue;
      if (!late?.(token)) return undefined;
      usesSupporting = true;
    }
  }
  if (usesSupporting) return lastTier;
  const matchesAll = (value: string, alias?: (token: string) => boolean) => {
    if (retry) return filterTokens.every(spellingMatcher(value, alias));
    const has = tokenMatcher(value);
    return filterTokens.every((term) => has(term) || (usesAlias && alias?.(term)));
  };
  const titleMatch = aliases
    ? aliases.titles.some(({ text, hasAlias }) => matchesAll(text, hasAlias))
    : searchTitles(entry.name, text).some((value) => matchesAll(value));
  if (titleMatch) return 0;
  return matchesAll(text.description, aliases?.description) ? 1 : 2;
}
/** Deprecated and Obsolete patterns, which CAPEC search excludes unless asked to include them. */
function inactive(entry: AttackPattern): boolean {
  return ['deprecated', 'obsolete'].includes(entry.status.toLowerCase());
}
/** Order matches by tier, then numeric ID. */
function ranked<T extends { id: string }>(matches: { entry: T; tier: number }[]): T[] {
  return matches
    .sort((a, b) => a.tier - b.tier || compareIds(a.entry, b.entry))
    .map(({ entry }) => entry);
}
function onPlatform(entry: Weakness, kind: 'language' | 'technology', value: string) {
  return entry.platforms?.some(
    (platform) => platform.kind === kind && (platform.name === value || platform.class === value),
  );
}
function canonical(
  snapshot: CatalogSnapshot,
  key: VocabularyKey,
  field: string,
  value: string | undefined,
): string | undefined {
  return value?.trim() ? resolveVocabulary(snapshot, key, field, value) : undefined;
}

/** One observed example a weakness records. */
type ObservedExample = NonNullable<Weakness['observedExamples']>[number];
/**
 * The recorded-evidence tests of one weakness search, resolved once: a taxonomy mapping test when
 * `taxonomyName` or `taxonomyEntryId` applies, both holding on the same mapping, and an observed
 * example test when `observedCveId` applies. The name resolves through `cweTaxonomyNames`; the
 * Entry_ID compares case-insensitively in the trimmed, whitespace-collapsed form it is stored in;
 * the CVE compares uppercased with the recorded reference.
 */
export function evidenceMatchers(
  snapshot: CatalogSnapshot,
  filters: WeaknessFilters,
): {
  mapping?: (mapping: TaxonomyMapping) => boolean;
  example?: (example: ObservedExample) => boolean;
} {
  const taxonomy = canonical(snapshot, 'cweTaxonomyNames', 'taxonomyName', filters.taxonomyName);
  const entryId = filters.taxonomyEntryId?.trim()
    ? exactKey(collapse(filters.taxonomyEntryId))
    : undefined;
  const cve = filters.observedCveId?.trim().toUpperCase() || undefined;
  return {
    ...(taxonomy || entryId
      ? {
          mapping: (mapping: TaxonomyMapping) =>
            (!taxonomy || mapping.taxonomy === taxonomy) &&
            (!entryId || (mapping.id !== undefined && exactKey(mapping.id) === entryId)),
        }
      : {}),
    ...(cve ? { example: (example: ObservedExample) => example.reference === cve } : {}),
  };
}
/**
 * The Entry_ID spelling a weakness mapping records for a `taxonomyEntryId` filter, matched as the
 * search matches it, or the trimmed, whitespace-collapsed value when no weakness records it.
 */
export function recordedEntryId(snapshot: CatalogSnapshot, value: string): string {
  const id = collapse(value);
  const folded = exactKey(id);
  for (const entry of snapshot.cwe.weaknesses.values())
    if (entry.type === 'weakness')
      for (const mapping of entry.taxonomyMappings ?? [])
        if (mapping.id !== undefined && exactKey(mapping.id) === folded) return mapping.id;
  return id;
}

/** Search weaknesses, preserving deterministic documented ordering over all matches. */
export function searchWeaknesses(snapshot: CatalogSnapshot, filters: WeaknessFilters): Weakness[] {
  const language = canonical(snapshot, 'languages', 'language', filters.language);
  const technology = canonical(snapshot, 'technologies', 'technology', filters.technology);
  const abstraction = canonical(snapshot, 'cweAbstractions', 'abstraction', filters.abstraction);
  const status = filters.status?.trim()
    ? resolveWeaknessStatus(snapshot, filters.status)
    : undefined;
  const mappingUsage = canonical(
    snapshot,
    'cweMappingUsages',
    'mappingUsage',
    filters.mappingUsage,
  );
  const impact = canonical(
    snapshot,
    'consequenceImpacts',
    'consequenceImpact',
    filters.consequenceImpact,
  );
  const { mapping, example } = evidenceMatchers(snapshot, filters);
  const scope = filters.viewId ? weaknessesInView(snapshot, filters.viewId) : undefined;
  const terms = tokens(filters.filter);
  return ranked(
    [...snapshot.cwe.weaknesses.values()].flatMap((entry) => {
      if (
        entry.type !== 'weakness' ||
        (scope && !scope.has(entry.id)) ||
        (mapping && !entry.taxonomyMappings?.some(mapping)) ||
        (example && !entry.observedExamples?.some(example)) ||
        (abstraction && entry.abstraction !== abstraction) ||
        (status && entry.status !== status) ||
        (mappingUsage && entry.mappingNotes?.usage !== mappingUsage) ||
        (language && !onPlatform(entry, 'language', language)) ||
        (technology && !onPlatform(entry, 'technology', technology)) ||
        (impact && !entry.consequences?.some((consequence) => consequence.impacts.includes(impact)))
      )
        return [];
      const tier = matchTier(entry, snapshot, terms, 'cwe');
      return tier === undefined ? [] : [{ entry, tier }];
    }),
  );
}

/** Search recorded CAPEC mappings; parent ATT&CK IDs match only subtechnique boundaries. */
export function searchAttackPatterns(
  snapshot: CatalogSnapshot,
  filters: AttackPatternFilters,
): AttackPattern[] {
  const abstraction = canonical(snapshot, 'capecAbstractions', 'abstraction', filters.abstraction);
  const severity = canonical(snapshot, 'capecSeverities', 'severity', filters.severity);
  const likelihood = canonical(snapshot, 'capecLikelihoods', 'likelihood', filters.likelihood);
  const terms = tokens(filters.filter);
  return ranked(
    [...snapshot.capec.attackPatterns.values()].flatMap((entry) => {
      if (
        (!filters.includeInactive && inactive(entry)) ||
        (abstraction && entry.abstraction !== abstraction) ||
        (severity && entry.typicalSeverity !== severity) ||
        (likelihood && entry.likelihoodOfAttack !== likelihood) ||
        (filters.cweId && !entry.relatedWeaknesses?.some((item) => item.id === filters.cweId)) ||
        (filters.attackTechniqueId &&
          !entry.attackTechniqueIds?.some(
            (item) =>
              item === filters.attackTechniqueId ||
              item.startsWith(`${filters.attackTechniqueId}.`),
          ))
      )
        return [];
      const tier = matchTier(entry, snapshot, terms, 'capec');
      return tier === undefined ? [] : [{ entry, tier }];
    }),
  );
}

/**
 * Whether one token of a text filter matches, on its own, a weakness or a pattern the inactive
 * setting admits. When none does, no subset of the tokens matches either, so a zero-hit notice
 * suggests fewer terms only when this holds. Match literal tokens and exact compound aliases,
 * stopping at the first match.
 */
export function someTokenMatches(
  snapshot: CatalogSnapshot,
  catalog: 'cwe' | 'capec',
  filter: string,
  includeInactive = false,
): boolean {
  const terms = [...new Set(tokens(filter))];
  const records =
    catalog === 'cwe'
      ? [...snapshot.cwe.weaknesses.values()].filter((entry) => entry.type === 'weakness')
      : [...snapshot.capec.attackPatterns.values()].filter(
          (entry) => includeInactive || !inactive(entry),
        );
  const texts = snapshot[catalog].searchText;
  const indexed = snapshot.searchAliases[catalog];
  return records.some((entry) => {
    const text = projection(entry, texts);
    const alias = indexed.get(entry.id);
    const supporting = supportingText(text, catalog);
    return (
      terms.some(spellingMatcher(primaryText(entry.name, text, catalog), alias?.primary)) ||
      (supporting !== undefined && terms.some(spellingMatcher(supporting, alias?.supporting)))
    );
  });
}

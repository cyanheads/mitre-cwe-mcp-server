/**
 * @fileoverview MITRE CWE Top 25 annual tables, keyed by view and weakness ID.
 * Copyright © 2006–2026, The MITRE Corporation. See THIRD_PARTY_NOTICES.md for the CWE license.
 * @module mcp-server/tools/top25-rankings
 */
import { z } from '@cyanheads/mcp-ts-core';
import type { CatalogView } from '@/services/catalog/types.js';

/** The year determines which metrics MITRE published. */
export const rankingSchema = z
  .object({
    rank: z.number().int().describe('Published rank in this annual CWE Top 25.'),
    score: z.number().describe('Annual CWE Top 25 score.'),
    kevCount: z
      .number()
      .int()
      .describe('CVEs in the Known Exploited Vulnerabilities catalog for this list.')
      .optional(),
    rankChange: z
      .union([
        z.number().int().describe('Signed change in places.'),
        z.literal('N/A').describe('MITRE marked the change as not applicable.'),
      ])
      .describe(
        'Change from the previous year. Positive means a rise in rank. N/A is a published value.',
      )
      .optional(),
    cveCount: z
      .number()
      .int()
      .describe('CVEs in the annual dataset mapped to this weakness.')
      .optional(),
    averageCvss: z.number().describe('Average CVSS score.').optional(),
    averageEpssPercent: z.number().describe('Average EPSS expressed as a percentage.').optional(),
  })
  .describe('MITRE’s annual ranking and published metrics.');

type Ranking = z.infer<typeof rankingSchema>;
interface AnnualTable {
  byId: ReadonlyMap<string, Ranking>;
  url: string;
}

const tables = new Map<string, AnnualTable>([
  [
    'CWE-1200',
    {
      url: 'https://cwe.mitre.org/top25/archive/2019/2019_cwe_top25.html',
      byId: new Map<string, Ranking>([
        ['CWE-119', { rank: 1, score: 75.56 }],
        ['CWE-79', { rank: 2, score: 45.69 }],
        ['CWE-20', { rank: 3, score: 43.61 }],
        ['CWE-200', { rank: 4, score: 32.12 }],
        ['CWE-125', { rank: 5, score: 26.53 }],
        ['CWE-89', { rank: 6, score: 24.54 }],
        ['CWE-416', { rank: 7, score: 17.94 }],
        ['CWE-190', { rank: 8, score: 17.35 }],
        ['CWE-352', { rank: 9, score: 15.54 }],
        ['CWE-22', { rank: 10, score: 14.1 }],
        ['CWE-78', { rank: 11, score: 11.47 }],
        ['CWE-787', { rank: 12, score: 11.08 }],
        ['CWE-287', { rank: 13, score: 10.78 }],
        ['CWE-476', { rank: 14, score: 9.74 }],
        ['CWE-732', { rank: 15, score: 6.33 }],
        ['CWE-434', { rank: 16, score: 5.5 }],
        ['CWE-611', { rank: 17, score: 5.48 }],
        ['CWE-94', { rank: 18, score: 5.36 }],
        ['CWE-798', { rank: 19, score: 5.12 }],
        ['CWE-400', { rank: 20, score: 5.04 }],
        ['CWE-772', { rank: 21, score: 5.04 }],
        ['CWE-426', { rank: 22, score: 4.4 }],
        ['CWE-502', { rank: 23, score: 4.3 }],
        ['CWE-269', { rank: 24, score: 4.23 }],
        ['CWE-295', { rank: 25, score: 4.06 }],
      ]),
    },
  ],
  [
    'CWE-1350',
    {
      url: 'https://cwe.mitre.org/top25/archive/2020/2020_cwe_top25.html',
      byId: new Map<string, Ranking>([
        ['CWE-79', { rank: 1, score: 46.82 }],
        ['CWE-787', { rank: 2, score: 46.17 }],
        ['CWE-20', { rank: 3, score: 33.47 }],
        ['CWE-125', { rank: 4, score: 26.5 }],
        ['CWE-119', { rank: 5, score: 23.73 }],
        ['CWE-89', { rank: 6, score: 20.69 }],
        ['CWE-200', { rank: 7, score: 19.16 }],
        ['CWE-416', { rank: 8, score: 18.87 }],
        ['CWE-352', { rank: 9, score: 17.29 }],
        ['CWE-78', { rank: 10, score: 16.44 }],
        ['CWE-190', { rank: 11, score: 15.81 }],
        ['CWE-22', { rank: 12, score: 13.67 }],
        ['CWE-476', { rank: 13, score: 8.35 }],
        ['CWE-287', { rank: 14, score: 8.17 }],
        ['CWE-434', { rank: 15, score: 7.38 }],
        ['CWE-732', { rank: 16, score: 6.95 }],
        ['CWE-94', { rank: 17, score: 6.53 }],
        ['CWE-522', { rank: 18, score: 5.49 }],
        ['CWE-611', { rank: 19, score: 5.33 }],
        ['CWE-798', { rank: 20, score: 5.19 }],
        ['CWE-502', { rank: 21, score: 4.93 }],
        ['CWE-269', { rank: 22, score: 4.87 }],
        ['CWE-400', { rank: 23, score: 4.14 }],
        ['CWE-306', { rank: 24, score: 3.85 }],
        ['CWE-862', { rank: 25, score: 3.77 }],
      ]),
    },
  ],
  [
    'CWE-1337',
    {
      url: 'https://cwe.mitre.org/top25/archive/2021/2021_cwe_top25.html',
      byId: new Map<string, Ranking>([
        ['CWE-787', { rank: 1, score: 65.93, rankChange: 1 }],
        ['CWE-79', { rank: 2, score: 46.84, rankChange: -1 }],
        ['CWE-125', { rank: 3, score: 24.9, rankChange: 1 }],
        ['CWE-20', { rank: 4, score: 20.47, rankChange: -1 }],
        ['CWE-78', { rank: 5, score: 19.55, rankChange: 5 }],
        ['CWE-89', { rank: 6, score: 19.54, rankChange: 0 }],
        ['CWE-416', { rank: 7, score: 16.83, rankChange: 1 }],
        ['CWE-22', { rank: 8, score: 14.69, rankChange: 4 }],
        ['CWE-352', { rank: 9, score: 14.46, rankChange: 0 }],
        ['CWE-434', { rank: 10, score: 8.45, rankChange: 5 }],
        ['CWE-306', { rank: 11, score: 7.93, rankChange: 13 }],
        ['CWE-190', { rank: 12, score: 7.12, rankChange: -1 }],
        ['CWE-502', { rank: 13, score: 6.71, rankChange: 8 }],
        ['CWE-287', { rank: 14, score: 6.58, rankChange: 0 }],
        ['CWE-476', { rank: 15, score: 6.54, rankChange: -2 }],
        ['CWE-798', { rank: 16, score: 6.27, rankChange: 4 }],
        ['CWE-119', { rank: 17, score: 5.84, rankChange: -12 }],
        ['CWE-862', { rank: 18, score: 5.47, rankChange: 7 }],
        ['CWE-276', { rank: 19, score: 5.09, rankChange: 22 }],
        ['CWE-200', { rank: 20, score: 4.74, rankChange: -13 }],
        ['CWE-522', { rank: 21, score: 4.21, rankChange: -3 }],
        ['CWE-732', { rank: 22, score: 4.2, rankChange: -6 }],
        ['CWE-611', { rank: 23, score: 4.02, rankChange: -4 }],
        ['CWE-918', { rank: 24, score: 3.78, rankChange: 3 }],
        ['CWE-77', { rank: 25, score: 3.58, rankChange: 6 }],
      ]),
    },
  ],
  [
    'CWE-1387',
    {
      url: 'https://cwe.mitre.org/top25/archive/2022/2022_cwe_top25.html',
      byId: new Map<string, Ranking>([
        ['CWE-787', { rank: 1, score: 64.2, kevCount: 62, rankChange: 0 }],
        ['CWE-79', { rank: 2, score: 45.97, kevCount: 2, rankChange: 0 }],
        ['CWE-89', { rank: 3, score: 22.11, kevCount: 7, rankChange: 3 }],
        ['CWE-20', { rank: 4, score: 20.63, kevCount: 20, rankChange: 0 }],
        ['CWE-125', { rank: 5, score: 17.67, kevCount: 1, rankChange: -2 }],
        ['CWE-78', { rank: 6, score: 17.53, kevCount: 32, rankChange: -1 }],
        ['CWE-416', { rank: 7, score: 15.5, kevCount: 28, rankChange: 0 }],
        ['CWE-22', { rank: 8, score: 14.08, kevCount: 19, rankChange: 0 }],
        ['CWE-352', { rank: 9, score: 11.53, kevCount: 1, rankChange: 0 }],
        ['CWE-434', { rank: 10, score: 9.56, kevCount: 6, rankChange: 0 }],
        ['CWE-476', { rank: 11, score: 7.15, kevCount: 0, rankChange: 4 }],
        ['CWE-502', { rank: 12, score: 6.68, kevCount: 7, rankChange: 1 }],
        ['CWE-190', { rank: 13, score: 6.53, kevCount: 2, rankChange: -1 }],
        ['CWE-287', { rank: 14, score: 6.35, kevCount: 4, rankChange: 0 }],
        ['CWE-798', { rank: 15, score: 5.66, kevCount: 0, rankChange: 1 }],
        ['CWE-862', { rank: 16, score: 5.53, kevCount: 1, rankChange: 2 }],
        ['CWE-77', { rank: 17, score: 5.42, kevCount: 5, rankChange: 8 }],
        ['CWE-306', { rank: 18, score: 5.15, kevCount: 6, rankChange: -7 }],
        ['CWE-119', { rank: 19, score: 4.85, kevCount: 6, rankChange: -2 }],
        ['CWE-276', { rank: 20, score: 4.84, kevCount: 0, rankChange: -1 }],
        ['CWE-918', { rank: 21, score: 4.27, kevCount: 8, rankChange: 3 }],
        ['CWE-362', { rank: 22, score: 3.57, kevCount: 6, rankChange: 11 }],
        ['CWE-400', { rank: 23, score: 3.56, kevCount: 2, rankChange: 4 }],
        ['CWE-611', { rank: 24, score: 3.38, kevCount: 0, rankChange: -1 }],
        ['CWE-94', { rank: 25, score: 3.32, kevCount: 4, rankChange: 3 }],
      ]),
    },
  ],
  [
    'CWE-1425',
    {
      url: 'https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html',
      byId: new Map<string, Ranking>([
        ['CWE-787', { rank: 1, score: 63.72, kevCount: 70, rankChange: 0 }],
        ['CWE-79', { rank: 2, score: 45.54, kevCount: 4, rankChange: 0 }],
        ['CWE-89', { rank: 3, score: 34.27, kevCount: 6, rankChange: 0 }],
        ['CWE-416', { rank: 4, score: 16.71, kevCount: 44, rankChange: 3 }],
        ['CWE-78', { rank: 5, score: 15.65, kevCount: 23, rankChange: 1 }],
        ['CWE-20', { rank: 6, score: 15.5, kevCount: 35, rankChange: -2 }],
        ['CWE-125', { rank: 7, score: 14.6, kevCount: 2, rankChange: -2 }],
        ['CWE-22', { rank: 8, score: 14.11, kevCount: 16, rankChange: 0 }],
        ['CWE-352', { rank: 9, score: 11.73, kevCount: 0, rankChange: 0 }],
        ['CWE-434', { rank: 10, score: 10.41, kevCount: 5, rankChange: 0 }],
        ['CWE-862', { rank: 11, score: 6.9, kevCount: 0, rankChange: 5 }],
        ['CWE-476', { rank: 12, score: 6.59, kevCount: 0, rankChange: -1 }],
        ['CWE-287', { rank: 13, score: 6.39, kevCount: 10, rankChange: 1 }],
        ['CWE-190', { rank: 14, score: 5.89, kevCount: 4, rankChange: -1 }],
        ['CWE-502', { rank: 15, score: 5.56, kevCount: 14, rankChange: -3 }],
        ['CWE-77', { rank: 16, score: 4.95, kevCount: 4, rankChange: 1 }],
        ['CWE-119', { rank: 17, score: 4.75, kevCount: 7, rankChange: 2 }],
        ['CWE-798', { rank: 18, score: 4.57, kevCount: 2, rankChange: -3 }],
        ['CWE-918', { rank: 19, score: 4.56, kevCount: 16, rankChange: 2 }],
        ['CWE-306', { rank: 20, score: 3.78, kevCount: 8, rankChange: -2 }],
        ['CWE-362', { rank: 21, score: 3.53, kevCount: 8, rankChange: 1 }],
        ['CWE-269', { rank: 22, score: 3.31, kevCount: 5, rankChange: 7 }],
        ['CWE-94', { rank: 23, score: 3.3, kevCount: 6, rankChange: 2 }],
        ['CWE-863', { rank: 24, score: 3.16, kevCount: 0, rankChange: 4 }],
        ['CWE-276', { rank: 25, score: 3.16, kevCount: 0, rankChange: -5 }],
      ]),
    },
  ],
  [
    'CWE-1430',
    {
      url: 'https://cwe.mitre.org/top25/archive/2024/2024_top25_list.html',
      byId: new Map<string, Ranking>([
        ['CWE-79', { rank: 1, score: 56.92, kevCount: 3, rankChange: 1 }],
        ['CWE-787', { rank: 2, score: 45.2, kevCount: 18, rankChange: -1 }],
        ['CWE-89', { rank: 3, score: 35.88, kevCount: 4, rankChange: 0 }],
        ['CWE-352', { rank: 4, score: 19.57, kevCount: 0, rankChange: 5 }],
        ['CWE-22', { rank: 5, score: 12.74, kevCount: 4, rankChange: 3 }],
        ['CWE-125', { rank: 6, score: 11.42, kevCount: 3, rankChange: 1 }],
        ['CWE-78', { rank: 7, score: 11.3, kevCount: 5, rankChange: -2 }],
        ['CWE-416', { rank: 8, score: 10.19, kevCount: 5, rankChange: -4 }],
        ['CWE-862', { rank: 9, score: 10.11, kevCount: 0, rankChange: 2 }],
        ['CWE-434', { rank: 10, score: 10.03, kevCount: 0, rankChange: 0 }],
        ['CWE-94', { rank: 11, score: 7.13, kevCount: 7, rankChange: 12 }],
        ['CWE-20', { rank: 12, score: 6.78, kevCount: 1, rankChange: -6 }],
        ['CWE-77', { rank: 13, score: 6.74, kevCount: 4, rankChange: 3 }],
        ['CWE-287', { rank: 14, score: 5.94, kevCount: 4, rankChange: -1 }],
        ['CWE-269', { rank: 15, score: 5.22, kevCount: 0, rankChange: 7 }],
        ['CWE-502', { rank: 16, score: 5.07, kevCount: 5, rankChange: -1 }],
        ['CWE-200', { rank: 17, score: 5.07, kevCount: 0, rankChange: 13 }],
        ['CWE-863', { rank: 18, score: 4.05, kevCount: 2, rankChange: 6 }],
        ['CWE-918', { rank: 19, score: 4.05, kevCount: 2, rankChange: 0 }],
        ['CWE-119', { rank: 20, score: 3.69, kevCount: 2, rankChange: -3 }],
        ['CWE-476', { rank: 21, score: 3.58, kevCount: 0, rankChange: -9 }],
        ['CWE-798', { rank: 22, score: 3.46, kevCount: 2, rankChange: -4 }],
        ['CWE-190', { rank: 23, score: 3.37, kevCount: 3, rankChange: -9 }],
        ['CWE-400', { rank: 24, score: 3.23, kevCount: 0, rankChange: 13 }],
        ['CWE-306', { rank: 25, score: 2.73, kevCount: 5, rankChange: -5 }],
      ]),
    },
  ],
  [
    'CWE-1435',
    {
      url: 'https://cwe.mitre.org/top25/archive/2025/2025_top25_list.html',
      byId: new Map<string, Ranking>([
        ['CWE-79', { rank: 1, score: 60.38, kevCount: 7, rankChange: 0 }],
        ['CWE-89', { rank: 2, score: 28.72, kevCount: 4, rankChange: 1 }],
        ['CWE-352', { rank: 3, score: 13.64, kevCount: 0, rankChange: 1 }],
        ['CWE-862', { rank: 4, score: 13.28, kevCount: 0, rankChange: 5 }],
        ['CWE-787', { rank: 5, score: 12.68, kevCount: 12, rankChange: -3 }],
        ['CWE-22', { rank: 6, score: 8.99, kevCount: 10, rankChange: -1 }],
        ['CWE-416', { rank: 7, score: 8.47, kevCount: 14, rankChange: 1 }],
        ['CWE-125', { rank: 8, score: 7.88, kevCount: 3, rankChange: -2 }],
        ['CWE-78', { rank: 9, score: 7.85, kevCount: 20, rankChange: -2 }],
        ['CWE-94', { rank: 10, score: 7.57, kevCount: 7, rankChange: 1 }],
        ['CWE-120', { rank: 11, score: 6.96, kevCount: 0, rankChange: 'N/A' }],
        ['CWE-434', { rank: 12, score: 6.87, kevCount: 4, rankChange: -2 }],
        ['CWE-476', { rank: 13, score: 6.41, kevCount: 0, rankChange: 8 }],
        ['CWE-121', { rank: 14, score: 5.75, kevCount: 4, rankChange: 'N/A' }],
        ['CWE-502', { rank: 15, score: 5.23, kevCount: 11, rankChange: 1 }],
        ['CWE-122', { rank: 16, score: 5.21, kevCount: 6, rankChange: 'N/A' }],
        ['CWE-863', { rank: 17, score: 4.14, kevCount: 4, rankChange: 1 }],
        ['CWE-20', { rank: 18, score: 4.09, kevCount: 2, rankChange: -6 }],
        ['CWE-284', { rank: 19, score: 4.07, kevCount: 1, rankChange: 'N/A' }],
        ['CWE-200', { rank: 20, score: 4.01, kevCount: 1, rankChange: -3 }],
        ['CWE-306', { rank: 21, score: 3.47, kevCount: 11, rankChange: 4 }],
        ['CWE-918', { rank: 22, score: 3.36, kevCount: 0, rankChange: -3 }],
        ['CWE-77', { rank: 23, score: 3.15, kevCount: 2, rankChange: -10 }],
        ['CWE-639', { rank: 24, score: 2.62, kevCount: 0, rankChange: 6 }],
        ['CWE-770', { rank: 25, score: 2.54, kevCount: 0, rankChange: 1 }],
      ]),
    },
  ],
  [
    'CWE-1477',
    {
      url: 'https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html',
      byId: new Map<string, Ranking>([
        [
          'CWE-79',
          {
            rank: 1,
            score: 44.24,
            cveCount: 7945,
            kevCount: 3,
            averageCvss: 6.11,
            averageEpssPercent: 0.32,
          },
        ],
        [
          'CWE-78',
          {
            rank: 2,
            score: 44.19,
            cveCount: 2034,
            kevCount: 16,
            averageCvss: 8.17,
            averageEpssPercent: 2.56,
          },
        ],
        [
          'CWE-89',
          {
            rank: 3,
            score: 39.93,
            cveCount: 3901,
            kevCount: 7,
            averageCvss: 7.43,
            averageEpssPercent: 0.62,
          },
        ],
        [
          'CWE-306',
          {
            rank: 4,
            score: 39.09,
            cveCount: 1603,
            kevCount: 13,
            averageCvss: 8.17,
            averageEpssPercent: 1.38,
          },
        ],
        [
          'CWE-284',
          {
            rank: 5,
            score: 38.28,
            cveCount: 3587,
            kevCount: 7,
            averageCvss: 7.19,
            averageEpssPercent: 0.52,
          },
        ],
        [
          'CWE-94',
          {
            rank: 6,
            score: 37.99,
            cveCount: 1857,
            kevCount: 14,
            averageCvss: 6.83,
            averageEpssPercent: 1.4,
          },
        ],
        [
          'CWE-22',
          {
            rank: 7,
            score: 37.73,
            cveCount: 2630,
            kevCount: 10,
            averageCvss: 7.03,
            averageEpssPercent: 1.06,
          },
        ],
        [
          'CWE-502',
          {
            rank: 8,
            score: 36.47,
            cveCount: 1219,
            kevCount: 11,
            averageCvss: 8.35,
            averageEpssPercent: 1.85,
          },
        ],
        [
          'CWE-416',
          {
            rank: 9,
            score: 34.84,
            cveCount: 2733,
            kevCount: 5,
            averageCvss: 7.83,
            averageEpssPercent: 0.44,
          },
        ],
        [
          'CWE-862',
          {
            rank: 10,
            score: 33.73,
            cveCount: 4530,
            kevCount: 2,
            averageCvss: 6.09,
            averageEpssPercent: 0.34,
          },
        ],
        [
          'CWE-20',
          {
            rank: 11,
            score: 33.32,
            cveCount: 1924,
            kevCount: 8,
            averageCvss: 6.99,
            averageEpssPercent: 0.75,
          },
        ],
        [
          'CWE-787',
          {
            rank: 12,
            score: 33.02,
            cveCount: 1563,
            kevCount: 8,
            averageCvss: 7.57,
            averageEpssPercent: 0.42,
          },
        ],
        [
          'CWE-918',
          {
            rank: 13,
            score: 32.91,
            cveCount: 1921,
            kevCount: 8,
            averageCvss: 6.79,
            averageEpssPercent: 0.74,
          },
        ],
        [
          'CWE-287',
          {
            rank: 14,
            score: 32.8,
            cveCount: 803,
            kevCount: 10,
            averageCvss: 7.77,
            averageEpssPercent: 1.53,
          },
        ],
        [
          'CWE-434',
          {
            rank: 15,
            score: 30.38,
            cveCount: 910,
            kevCount: 6,
            averageCvss: 7.86,
            averageEpssPercent: 1.77,
          },
        ],
        [
          'CWE-122',
          {
            rank: 16,
            score: 29.82,
            cveCount: 1509,
            kevCount: 4,
            averageCvss: 7.65,
            averageEpssPercent: 0.64,
          },
        ],
        [
          'CWE-288',
          {
            rank: 17,
            score: 29.22,
            cveCount: 299,
            kevCount: 7,
            averageCvss: 7.83,
            averageEpssPercent: 2.35,
          },
        ],
        [
          'CWE-269',
          {
            rank: 18,
            score: 29.15,
            cveCount: 1200,
            kevCount: 4,
            averageCvss: 7.91,
            averageEpssPercent: 0.4,
          },
        ],
        [
          'CWE-121',
          {
            rank: 19,
            score: 28.22,
            cveCount: 1337,
            kevCount: 2,
            averageCvss: 7.97,
            averageEpssPercent: 0.74,
          },
        ],
        [
          'CWE-125',
          {
            rank: 20,
            score: 28.2,
            cveCount: 2119,
            kevCount: 2,
            averageCvss: 6.66,
            averageEpssPercent: 0.41,
          },
        ],
        [
          'CWE-200',
          {
            rank: 21,
            score: 27.51,
            cveCount: 1944,
            kevCount: 3,
            averageCvss: 6.04,
            averageEpssPercent: 0.53,
          },
        ],
        [
          'CWE-863',
          {
            rank: 22,
            score: 26.99,
            cveCount: 1796,
            kevCount: 2,
            averageCvss: 6.47,
            averageEpssPercent: 0.43,
          },
        ],
        [
          'CWE-693',
          {
            rank: 23,
            score: 26.7,
            cveCount: 500,
            kevCount: 5,
            averageCvss: 7.17,
            averageEpssPercent: 0.8,
          },
        ],
        [
          'CWE-77',
          {
            rank: 24,
            score: 26.69,
            cveCount: 752,
            kevCount: 2,
            averageCvss: 7.39,
            averageEpssPercent: 3.07,
          },
        ],
        [
          'CWE-98',
          {
            rank: 25,
            score: 26.61,
            cveCount: 810,
            kevCount: 2,
            averageCvss: 7.97,
            averageEpssPercent: 0.7,
          },
        ],
      ]),
    },
  ],
]);

/** Require the same annual list and complete member set, in any XML order. */
export function top25Rankings(view: CatalogView): { table?: AnnualTable; notice?: string } {
  const table = tables.get(view.id);
  const year = /\b(\d{4}) CWE Top 25\b/i.exec(view.name)?.[1];
  if (year && !table?.url.includes(`/archive/${year}/`))
    return { notice: 'Ranking figures are unavailable for this CWE Top 25 view and year.' };
  if (!table) return {};
  if (
    view.members.length !== table.byId.size ||
    new Set(view.members.map(({ id }) => id)).size !== table.byId.size ||
    view.members.some(({ id }) => !table.byId.has(id))
  ) {
    return {
      notice:
        'Ranking figures are unavailable because the view members differ from the published CWE Top 25.',
    };
  }
  return { table };
}

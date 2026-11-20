import { readdir } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import {
  resolveCodexProfile,
  selectedScanProfile,
  type JsonObject,
} from "./config.js";
import { isRecord } from "./record.js";
import { canonicalConfigPath } from "./runtime.js";
import { isWithin } from "./trusted-executable.js";

function hasNullSkillConfig(config: JsonObject): boolean {
  const rootSkills = config["skills"];
  const profileSkills = selectedScanProfile(config)?.["skills"];
  const hasNullEntry = (skills: unknown) =>
    isRecord(skills) &&
    Array.isArray(skills["config"]) &&
    skills["config"].some((entry) => entry === null);
  return (
    rootSkills === null ||
    (isRecord(rootSkills) && rootSkills["config"] === null) ||
    profileSkills === null ||
    hasNullEntry(rootSkills) ||
    hasNullEntry(profileSkills)
  );
}

async function matchesCanonicalPath(
  entry: unknown,
  paths: ReadonlySet<string>,
): Promise<boolean> {
  if (!isRecord(entry)) return false;
  const path = entry["path"];
  if (typeof path !== "string" || !isAbsolute(path)) return false;
  try {
    return paths.has(await canonicalConfigPath(path));
  } catch {
    return false;
  }
}

/** Keep native skill injection out of the denied credential home. The scan
 * prompt loads the same workflow from CODEX_SECURITY_PLUGIN_ROOT instead. */
export async function scanSkillConfig(
  config: JsonObject,
  plugin: { pluginRoot: string; installedRoot: string },
  credentialHome: string,
): Promise<JsonObject> {
  const [home, installedRoot] = await Promise.all([
    canonicalConfigPath(credentialHome),
    canonicalConfigPath(plugin.installedRoot),
  ]);
  if (!isWithin(home, installedRoot)) return config;
  const skills = await readdir(join(plugin.pluginRoot, "skills"), {
    withFileTypes: true,
  }).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return [];
    throw error;
  });
  const paths = new Set(
    await Promise.all(
      skills
        .filter((entry) => entry.isDirectory())
        .map((entry) =>
          canonicalConfigPath(
            join(installedRoot, "skills", entry.name, "SKILL.md"),
          ),
        ),
    ),
  );
  if (paths.size === 0) return config;
  // Leave null settings intact for native Codex configuration validation.
  if (hasNullSkillConfig(config)) return config;
  const configured = resolveCodexProfile(config)["skills"];
  // Leave malformed user settings intact so native configuration reports them.
  if (configured !== undefined && !isRecord(configured)) return config;
  const entries = configured?.["config"];
  if (entries !== undefined && !Array.isArray(entries)) return config;
  const retainedEntries = await Promise.all(
    (entries ?? []).map(async (entry) => ({
      entry,
      matchesDisabledPath: await matchesCanonicalPath(entry, paths),
    })),
  );
  const selection = {
    ...configured,
    config: [
      ...retainedEntries
        .filter(({ matchesDisabledPath }) => !matchesDisabledPath)
        .map(({ entry }) => entry),
      // Codex resolves path aliases and applies the last matching rule.
      ...Array.from(paths, (path) => ({ path, enabled: false })),
    ],
  } as JsonObject;
  const updated = structuredClone(config);
  updated["skills"] = selection;
  const profile = selectedScanProfile(updated);
  if (profile) profile["skills"] = selection;
  return updated;
}

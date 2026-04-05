import * as fs from 'fs';
import * as path from 'path';

/**
 * Persisted allowlist structure stored in `.promptshield/allowlist.json`.
 */
interface AllowlistData {
  /** Exact values the user has permanently allowed. */
  global: string[];
  /** Regex-compatible patterns whose matches should be skipped. */
  patterns: string[];
  /** File paths (relative to workspace root) excluded from scanning. */
  files: string[];
}

const EMPTY_DATA: AllowlistData = { global: [], patterns: [], files: [] };
const ALLOWLIST_DIR = '.promptshield';
const ALLOWLIST_FILE = 'allowlist.json';

/**
 * Manages a workspace-level allowlist that lets users suppress known
 * false positives or intentionally-included secrets.
 *
 * The allowlist is stored as a JSON file at
 * `<workspace>/.promptshield/allowlist.json` and contains three
 * independent lists: exact global values, regex patterns, and
 * excluded file paths.
 */
export class AllowlistManager {
  private data: AllowlistData = { ...EMPTY_DATA, global: [], patterns: [], files: [] };
  private filePath: string = '';
  private loaded = false;

  // -----------------------------------------------------------------------
  // Lifecycle
  // -----------------------------------------------------------------------

  /**
   * Load the allowlist from disk. If the file does not exist a blank
   * allowlist is created in memory (nothing is written until
   * {@link save} is called).
   */
  async load(workspacePath: string): Promise<void> {
    this.filePath = path.join(workspacePath, ALLOWLIST_DIR, ALLOWLIST_FILE);

    try {
      const raw = await fs.promises.readFile(this.filePath, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<AllowlistData>;
      this.data = {
        global: Array.isArray(parsed.global) ? parsed.global : [],
        patterns: Array.isArray(parsed.patterns) ? parsed.patterns : [],
        files: Array.isArray(parsed.files) ? parsed.files : [],
      };
    } catch {
      // File missing or corrupt -- start fresh.
      this.data = { global: [], patterns: [], files: [] };
    }

    this.loaded = true;
  }

  // -----------------------------------------------------------------------
  // Queries
  // -----------------------------------------------------------------------

  /**
   * Returns `true` if `match` appears verbatim in the global
   * allowlist.
   */
  isAllowed(match: string): boolean {
    return this.data.global.includes(match);
  }

  /**
   * Returns `true` if `match` is matched by any pattern in the
   * pattern allowlist.
   */
  matchesPattern(match: string): boolean {
    return this.data.patterns.some((pattern) => {
      try {
        return new RegExp(pattern).test(match);
      } catch {
        // Silently skip invalid patterns.
        return false;
      }
    });
  }

  /**
   * Returns `true` if `filePath` (absolute or workspace-relative) is
   * in the file exclusion list. Comparison is performed against
   * normalised path segments so both relative and absolute paths
   * work.
   */
  isFileExcluded(filePath: string): boolean {
    const normalised = filePath.replace(/\\/g, '/');
    return this.data.files.some((excluded) => {
      const normExcluded = excluded.replace(/\\/g, '/');
      return (
        normalised === normExcluded ||
        normalised.endsWith(`/${normExcluded}`)
      );
    });
  }

  // -----------------------------------------------------------------------
  // Mutations
  // -----------------------------------------------------------------------

  /**
   * Add an exact value to the global allowlist. Duplicates are
   * silently ignored. The change is persisted immediately.
   */
  async addToGlobal(value: string): Promise<void> {
    if (!this.data.global.includes(value)) {
      this.data.global.push(value);
      await this.save();
    }
  }

  /**
   * Add a regex pattern to the pattern allowlist. Duplicates are
   * silently ignored. The change is persisted immediately.
   */
  async addPattern(pattern: string): Promise<void> {
    // Validate the pattern before storing it.
    try {
      new RegExp(pattern);
    } catch {
      throw new Error(`Invalid regex pattern: ${pattern}`);
    }

    if (!this.data.patterns.includes(pattern)) {
      this.data.patterns.push(pattern);
      await this.save();
    }
  }

  /**
   * Persist the current in-memory allowlist to disk, creating the
   * `.promptshield` directory if it does not already exist.
   */
  async save(): Promise<void> {
    if (!this.filePath) {
      throw new Error(
        'AllowlistManager has not been loaded -- call load() first.',
      );
    }

    const dir = path.dirname(this.filePath);
    await fs.promises.mkdir(dir, { recursive: true });
    await fs.promises.writeFile(
      this.filePath,
      JSON.stringify(this.data, null, 2) + '\n',
      'utf-8',
    );
  }
}

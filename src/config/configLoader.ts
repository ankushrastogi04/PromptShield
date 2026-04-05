import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';
import { PolicyConfig, getDefaultProfile } from '../policy/profiles';
import { PolicyProfile } from '../utils/constants';

export class ConfigLoader {
  async loadProjectConfig(workspacePath: string): Promise<Partial<PolicyConfig>> {
    const configPath = path.join(workspacePath, '.promptshield', 'config.json');
    return this.readConfigFile(configPath);
  }

  async loadUserConfig(): Promise<Partial<PolicyConfig>> {
    const configPath = path.join(os.homedir(), '.promptshield', 'config.json');
    return this.readConfigFile(configPath);
  }

  mergeConfigs(base: PolicyConfig, ...overrides: Partial<PolicyConfig>[]): PolicyConfig {
    let merged = { ...base };
    for (const override of overrides) {
      merged = Object.assign(merged, override);
    }
    return merged;
  }

  async getEffectiveConfig(
    workspacePath: string,
    profileName: PolicyProfile
  ): Promise<PolicyConfig> {
    const defaultConfig = getDefaultProfile(profileName);
    const projectConfig = await this.loadProjectConfig(workspacePath);
    const userConfig = await this.loadUserConfig();

    return this.mergeConfigs(defaultConfig, projectConfig, userConfig);
  }

  private async readConfigFile(filePath: string): Promise<Partial<PolicyConfig>> {
    try {
      const content = await fs.readFile(filePath, 'utf-8');
      return JSON.parse(content);
    } catch {
      return {};
    }
  }
}

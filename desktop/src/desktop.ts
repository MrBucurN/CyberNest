import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { EngineInfo, Format, Project, ScanEvent, ScanFinished, ScannerId } from './types';

export const desktop = {
  health: () => invoke<EngineInfo>('engine_health'),
  choose: () => invoke<Project | null>('choose_project'),
  scan: (projectId: string, scanners: ScannerId[]) =>
    invoke<string>('start_scan', { projectId, scanners }),
  cancel: () => invoke<void>('cancel_scan'),
  export: (format: Format) => invoke<boolean>('export_report', { format }),
  openReference: (url: string) => invoke<void>('open_reference', { url }),
  onEvent: (fn: (event: ScanEvent) => void) =>
    listen<ScanEvent>('scan-event', (e) => fn(e.payload)),
  onFinished: (fn: (event: ScanFinished) => void) =>
    listen<ScanFinished>('scan-finished', (e) => fn(e.payload)),
  onFailed: (fn: (message: string) => void) =>
    listen<{ error: string }>('scan-failed', (e) => fn(e.payload.error)),
};

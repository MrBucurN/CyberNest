import type { Language } from './types';

const messages = {
  overview: ['Security overview', 'Güvenlik özeti', 'Resumen de seguridad', 'Sicherheitsübersicht'],
  total: ['Total findings', 'Toplam bulgu', 'Hallazgos totales', 'Befunde gesamt'],
  critical: ['Critical', 'Kritik', 'Crítico', 'Kritisch'],
  high: ['High risk', 'Yüksek risk', 'Riesgo alto', 'Hohes Risiko'],
  medium: ['Medium', 'Orta', 'Medio', 'Mittel'],
  low: ['Low', 'Düşük', 'Bajo', 'Niedrig'],
  none: ['None', 'Yok', 'Ninguno', 'Keine'],
  recent: ['Recent scans', 'Son taramalar', 'Análisis recientes', 'Letzte Scans'],
  project: ['Project', 'Proje', 'Proyecto', 'Projekt'],
  status: ['Status', 'Durum', 'Estado', 'Status'],
  completed: ['Completed', 'Tamamlandı', 'Completado', 'Abgeschlossen'],
  cancelled: ['Cancelled', 'İptal edildi', 'Cancelado', 'Abgebrochen'],
  partial: ['Partial coverage', 'Eksik kapsam', 'Cobertura parcial', 'Teilweise Abdeckung'],
  noHistory: [
    'Scans from this session will appear here.',
    'Bu oturumdaki taramalar burada görünür.',
    'Los análisis de esta sesión aparecerán aquí.',
    'Scans dieser Sitzung erscheinen hier.',
  ],
  distribution: [
    'Severity distribution',
    'Önem dağılımı',
    'Distribución de gravedad',
    'Schweregradverteilung',
  ],
  engineTitle: ['Scan engine', 'Tarama motoru', 'Motor de análisis', 'Scan-Engine'],
  pythonEngine: [
    'Python security engine',
    'Python güvenlik motoru',
    'Motor de seguridad Python',
    'Python-Sicherheitsengine',
  ],
  online: ['Engine online', 'Motor çevrimiçi', 'Motor conectado', 'Engine online'],
  offline: [
    'Engine unavailable',
    'Motor kullanılamıyor',
    'Motor no disponible',
    'Engine nicht verfügbar',
  ],
  loading: [
    'Connecting to engine',
    'Motora bağlanılıyor',
    'Conectando al motor',
    'Verbindung zur Engine',
  ],
  version: ['Version', 'Sürüm', 'Versión', 'Version'],
  preference: [
    'Appearance & language',
    'Görünüm ve dil',
    'Apariencia e idioma',
    'Darstellung und Sprache',
  ],
  preferencesNote: [
    'Preferences are saved on this device.',
    'Tercihler bu cihazda saklanır.',
    'Las preferencias se guardan en este dispositivo.',
    'Einstellungen werden auf diesem Gerät gespeichert.',
  ],
  readyStatus: ['Ready', 'Hazır', 'Listo', 'Bereit'],
  scanSetup: [
    'Scan configuration',
    'Tarama yapılandırması',
    'Configuración del análisis',
    'Scan-Konfiguration',
  ],
  folder: ['Project folder', 'Proje klasörü', 'Carpeta del proyecto', 'Projektordner'],
  selectFirst: [
    'Choose a project folder to start.',
    'Başlamak için bir proje klasörü seçin.',
    'Elige una carpeta para empezar.',
    'Wähle zuerst einen Projektordner.',
  ],
  chooseScanner: [
    'Select at least one scanner.',
    'En az bir tarayıcı seçin.',
    'Selecciona al menos un analizador.',
    'Wähle mindestens einen Scanner.',
  ],
  activity: ['Scan activity', 'Tarama etkinliği', 'Actividad del análisis', 'Scan-Aktivität'],
  starting: ['Starting', 'Başlatılıyor', 'Iniciando', 'Startet'],
  scanStarted: ['Scan started', 'Tarama başladı', 'Análisis iniciado', 'Scan gestartet'],
  scannerStarted: [
    'Scanner started',
    'Tarayıcı başladı',
    'Analizador iniciado',
    'Scanner gestartet',
  ],
  scannerFinished: [
    'Scanner finished',
    'Tarayıcı tamamlandı',
    'Analizador finalizado',
    'Scanner beendet',
  ],
  intelligence: ['Intelligence', 'Güvenlik bilgisi', 'Inteligencia', 'Sicherheitsdaten'],
  inventory: ['Inventory', 'Envanter', 'Inventario', 'Inventar'],
  sbom: ['SBOM exports', 'SBOM dışa aktarma', 'Exportaciones SBOM', 'SBOM-Exporte'],
  references: ['References', 'Kaynaklar', 'Referencias', 'Referenzen'],
  freshness: ['Data freshness', 'Veri güncelliği', 'Actualidad de datos', 'Datenstand'],
  source: ['Source', 'Kaynak', 'Fuente', 'Quelle'],
  close: ['Close', 'Kapat', 'Cerrar', 'Schließen'],
  listed: ['Listed', 'Listede', 'En la lista', 'Gelistet'],
  exportNote: [
    'Save the latest scan in your preferred format.',
    'Son taramayı istediğiniz biçimde kaydedin.',
    'Guarda el último análisis en el formato que prefieras.',
    'Speichere den letzten Scan im gewünschten Format.',
  ],
  diagnostics: ['Diagnostics', 'Tanılama', 'Diagnóstico', 'Diagnose'],
  capabilities: [
    'Python source and dependency scanning',
    'Python kaynak ve bağımlılık taraması',
    'Análisis de código y dependencias Python',
    'Prüfung von Python-Code und Abhängigkeiten',
  ],
  resultCount: [
    'Matching findings',
    'Eşleşen bulgular',
    'Hallazgos coincidentes',
    'Passende Befunde',
  ],
  history: ['Scan history', 'Tarama geçmişi', 'Historial de análisis', 'Scan-Verlauf'],
  viewHistory: ['View history', 'Geçmişi göster', 'Ver historial', 'Verlauf ansehen'],
  failed: ['Failed', 'Başarısız', 'Fallido', 'Fehlgeschlagen'],
  incomplete: ['Incomplete', 'Eksik', 'Incompleto', 'Unvollständig'],
  warnings: ['Coverage warnings', 'Kapsam uyarıları', 'Avisos de cobertura', 'Abdeckungswarnungen'],
  unavailableData: [
    'Data unavailable',
    'Veri kullanılamıyor',
    'Datos no disponibles',
    'Daten nicht verfügbar',
  ],
  advisory: ['CVE / advisory', 'CVE / duyuru', 'CVE / aviso', 'CVE / Hinweis'],
  desktop: ['Windows desktop', 'Windows masaüstü', 'Escritorio Windows', 'Windows-Desktop'],
  reportedFindings: [
    'Reported findings',
    'Raporlanan bulgular',
    'Hallazgos informados',
    'Gemeldete Befunde',
  ],
  manifests: [
    'Discovered manifests',
    'Bulunan bildirim dosyaları',
    'Archivos detectados',
    'Erkannte Dateien',
  ],
  complete: ['Complete', 'Tam', 'Completo', 'Vollständig'],
  unknownCoverage: ['Unknown', 'Bilinmiyor', 'Desconocido', 'Unbekannt'],
  noReportedFindings: [
    'No reported findings',
    'Raporlanan bulgu yok',
    'Sin hallazgos informados',
    'Keine gemeldeten Befunde',
  ],
  fixedVersion: ['Fixed version', 'Düzeltilen sürüm', 'Versión corregida', 'Behobene Version'],
  sbomNote: [
    'Export the inventory reported by the latest scan. Relationships may be incomplete.',
    'Son taramanın envanterini dışa aktarın. İlişkiler eksik olabilir.',
    'Exporta el inventario del último análisis. Las relaciones pueden estar incompletas.',
    'Exportiert das Inventar des letzten Scans. Beziehungen können unvollständig sein.',
  ],
} satisfies Record<string, [string, string, string, string]>;

export type PhaseLabel = keyof typeof messages;
export function phaseText(language: Language, key: PhaseLabel) {
  return messages[key][(['en', 'tr', 'es', 'de'] as const).indexOf(language)];
}

export function severityText(language: Language, severity: string) {
  const levels: Record<string, PhaseLabel> = {
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
    NONE: 'none',
  };
  const key = levels[severity.toUpperCase()];
  return key
    ? phaseText(language, key)
    : severity === 'UNKNOWN'
      ? ['Unknown', 'Bilinmiyor', 'Desconocido', 'Unbekannt'][
          (['en', 'tr', 'es', 'de'] as const).indexOf(language)
        ]
      : severity;
}

export function coverageText(language: Language, value: string) {
  const labels: Record<string, PhaseLabel> = {
    complete: 'complete',
    incomplete: 'incomplete',
    partial: 'partial',
    unknown: 'unknownCoverage',
  };
  return labels[value] ? phaseText(language, labels[value]) : value;
}

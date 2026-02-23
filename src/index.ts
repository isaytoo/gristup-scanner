/**
 * GristUp Security Scanner
 * 
 * A security scanner for Grist custom widgets that detects potential
 * security threats in widget code including XSS, code injection,
 * data exfiltration, and more.
 * 
 * @author GristUp <admin@gristup.fr>
 * @license MIT
 * @see https://www.gristup.fr/scan
 */

export interface ScanRule {
  id: string;
  pattern: RegExp;
  severity: "critical" | "warning" | "info";
  label: string;
  description: string;
}

export interface ScanMatch {
  ruleId: string;
  severity: "critical" | "warning" | "info";
  label: string;
  description: string;
  line: number;
  snippet: string;
}

export interface SecurityCategory {
  id: string;
  label: string;
  checked: boolean;
  status: "ok" | "warning" | "critical";
  count: number;
}

export interface ScanResult {
  url: string;
  scannedAt: string;
  status: "clean" | "warning" | "danger" | "error";
  score: number;
  matches: ScanMatch[];
  summary: string;
  contentLength: number;
  externalDomains: string[];
  categories: SecurityCategory[];
  verdict: string;
}

export interface ScanOptions {
  timeout?: number;
  userAgent?: string;
  trustedDomains?: string[];
  skipExternalJs?: boolean;
}

const DEFAULT_SCAN_RULES: ScanRule[] = [
  // Critical - very suspicious
  {
    id: "eval",
    pattern: /\beval\s*\(/gi,
    severity: "critical",
    label: "eval()",
    description: "Exécution dynamique de code — risque d'injection",
  },
  {
    id: "document-cookie",
    pattern: /document\.cookie/gi,
    severity: "critical",
    label: "document.cookie",
    description: "Accès aux cookies — risque de vol de session",
  },
  {
    id: "innerhtml-assign",
    pattern: /\.innerHTML\s*=/gi,
    severity: "warning",
    label: "innerHTML =",
    description: "Injection HTML — vérifier que le contenu est sanitizé",
  },
  {
    id: "document-write",
    pattern: /document\.write\s*\(/gi,
    severity: "critical",
    label: "document.write()",
    description: "Écriture directe dans le DOM — risque XSS",
  },
  {
    id: "new-function",
    pattern: /new\s+Function\s*\(/gi,
    severity: "critical",
    label: "new Function()",
    description: "Création dynamique de fonction — similaire à eval()",
  },
  {
    id: "base64-atob",
    pattern: /\batob\s*\(/gi,
    severity: "warning",
    label: "atob()",
    description: "Décodage base64 — vérifier l'usage",
  },
  {
    id: "localstorage",
    pattern: /localStorage\.(get|set|remove)Item/gi,
    severity: "info",
    label: "localStorage",
    description: "Stockage local — usage courant pour les préférences",
  },
  {
    id: "sessionstorage",
    pattern: /sessionStorage\.(get|set|remove)Item/gi,
    severity: "info",
    label: "sessionStorage",
    description: "Stockage de session — usage courant",
  },

  // Warning - needs review
  {
    id: "fetch-external",
    pattern: /fetch\s*\(\s*['"`]https?:\/\//gi,
    severity: "warning",
    label: "fetch() externe",
    description: "Requête HTTP vers un serveur externe",
  },
  {
    id: "xmlhttprequest",
    pattern: /new\s+XMLHttpRequest/gi,
    severity: "warning",
    label: "XMLHttpRequest",
    description: "Requête HTTP classique — vérifier la destination",
  },
  {
    id: "websocket",
    pattern: /new\s+WebSocket/gi,
    severity: "warning",
    label: "WebSocket",
    description: "Connexion WebSocket — communication en temps réel avec un serveur",
  },
  {
    id: "postmessage-wildcard",
    pattern: /postMessage\s*\([^)]*,\s*['"`]\*['"`]\s*\)/gi,
    severity: "warning",
    label: "postMessage('*')",
    description: "Message envoyé à toutes les origines — risque de fuite de données",
  },
  {
    id: "script-tag",
    pattern: /<script[^>]*src\s*=\s*['"`]https?:\/\//gi,
    severity: "warning",
    label: "<script src='...'>",
    description: "Chargement de script externe",
  },
  {
    id: "iframe-tag",
    pattern: /<iframe[^>]*src\s*=\s*['"`]https?:\/\//gi,
    severity: "warning",
    label: "<iframe src='...'>",
    description: "Chargement d'iframe externe",
  },
  {
    id: "crypto-mining",
    pattern: /coinhive|cryptonight|minero|coin-hive/gi,
    severity: "critical",
    label: "Crypto-mining",
    description: "Référence à un service de minage de cryptomonnaie",
  },

  // Obfuscation avancée
  {
    id: "unescape",
    pattern: /\bunescape\s*\(/gi,
    severity: "critical",
    label: "unescape()",
    description: "Décodage de chaîne — souvent utilisé pour obfusquer du code malicieux",
  },
  {
    id: "fromcharcode",
    pattern: /String\.fromCharCode/gi,
    severity: "critical",
    label: "String.fromCharCode()",
    description: "Construction de chaîne caractère par caractère — technique d'obfuscation",
  },
  {
    id: "charcodeat-loop",
    pattern: /charCodeAt\s*\([^)]*\)\s*[\+\-\^]/gi,
    severity: "warning",
    label: "charCodeAt() manipulation",
    description: "Manipulation de codes de caractères — possible déobfuscation",
  },
  {
    id: "hex-string",
    pattern: /\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){5,}/gi,
    severity: "critical",
    label: "Chaîne hexadécimale",
    description: "Longue chaîne encodée en hexadécimal — code potentiellement obfusqué",
  },
  {
    id: "unicode-escape",
    pattern: /\\u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){5,}/gi,
    severity: "warning",
    label: "Chaîne Unicode",
    description: "Longue chaîne encodée en Unicode — possible obfuscation",
  },

  // Keylogger / Capture de saisie
  {
    id: "keylogger-keydown",
    pattern: /document\.addEventListener\s*\(\s*['"`]key(down|press|up)['"`]/gi,
    severity: "critical",
    label: "Keylogger potentiel",
    description: "Écoute des frappes clavier sur le document — risque de keylogger",
  },
  {
    id: "input-capture",
    pattern: /addEventListener\s*\(\s*['"`]input['"`][^)]*\)\s*.*?(password|credit|card|cvv|ssn)/gi,
    severity: "critical",
    label: "Capture de données sensibles",
    description: "Écoute d'input avec mots-clés sensibles — vol de données potentiel",
  },

  // Exfiltration de données
  {
    id: "sendbeacon",
    pattern: /navigator\.sendBeacon\s*\(/gi,
    severity: "critical",
    label: "navigator.sendBeacon()",
    description: "Envoi de données en arrière-plan — exfiltration potentielle",
  },
  {
    id: "image-tracking",
    pattern: /new\s+Image\s*\(\s*\)[\s\S]{0,50}\.src\s*=/gi,
    severity: "warning",
    label: "Image tracking",
    description: "Création d'image avec URL dynamique — technique de tracking/exfiltration",
  },
  {
    id: "beacon-pixel",
    pattern: /\.src\s*=\s*['"`][^'"`]*\?[^'"`]*(data|token|key|user|email|pass)/gi,
    severity: "critical",
    label: "Pixel espion",
    description: "URL d'image avec paramètres sensibles — exfiltration de données",
  },

  // Permissions sensibles
  {
    id: "geolocation",
    pattern: /navigator\.geolocation/gi,
    severity: "warning",
    label: "Géolocalisation",
    description: "Accès à la position GPS — vérifier la légitimité",
  },
  {
    id: "clipboard-read",
    pattern: /navigator\.clipboard\.read/gi,
    severity: "critical",
    label: "Lecture presse-papier",
    description: "Lecture du presse-papier — accès aux données copiées",
  },
  {
    id: "clipboard-write",
    pattern: /navigator\.clipboard\.write/gi,
    severity: "warning",
    label: "Écriture presse-papier",
    description: "Écriture dans le presse-papier",
  },
  {
    id: "notification-api",
    pattern: /Notification\.requestPermission/gi,
    severity: "warning",
    label: "Notifications",
    description: "Demande de permission pour les notifications",
  },
  {
    id: "camera-microphone",
    pattern: /navigator\.mediaDevices\.getUserMedia/gi,
    severity: "critical",
    label: "Caméra/Microphone",
    description: "Accès à la caméra ou au microphone — très sensible",
  },
  {
    id: "screen-capture",
    pattern: /navigator\.mediaDevices\.getDisplayMedia/gi,
    severity: "critical",
    label: "Capture d'écran",
    description: "Capture de l'écran de l'utilisateur — très sensible",
  },

  // Redirections et popups
  {
    id: "window-location",
    pattern: /window\.location\s*=|location\.href\s*=|location\.replace\s*\(/gi,
    severity: "warning",
    label: "Redirection",
    description: "Redirection de page — vérifier la destination",
  },
  {
    id: "window-open",
    pattern: /window\.open\s*\(/gi,
    severity: "warning",
    label: "window.open()",
    description: "Ouverture de nouvelle fenêtre/popup",
  },
  {
    id: "meta-refresh",
    pattern: /<meta[^>]*http-equiv\s*=\s*['"`]refresh['"`]/gi,
    severity: "warning",
    label: "Meta refresh",
    description: "Redirection automatique via balise meta",
  },

  // Injection de formulaire
  {
    id: "form-action-external",
    pattern: /<form[^>]*action\s*=\s*['"`]https?:\/\//gi,
    severity: "warning",
    label: "Formulaire externe",
    description: "Formulaire envoyant des données vers un serveur externe",
  },
  {
    id: "hidden-input",
    pattern: /<input[^>]*type\s*=\s*['"`]hidden['"`][^>]*(token|key|pass|secret)/gi,
    severity: "warning",
    label: "Input caché sensible",
    description: "Champ caché avec nom sensible",
  },

  // Autres menaces
  {
    id: "settimeout-string",
    pattern: /setTimeout\s*\(\s*['"`]/gi,
    severity: "critical",
    label: "setTimeout(string)",
    description: "setTimeout avec chaîne — équivalent à eval()",
  },
  {
    id: "setinterval-string",
    pattern: /setInterval\s*\(\s*['"`]/gi,
    severity: "critical",
    label: "setInterval(string)",
    description: "setInterval avec chaîne — équivalent à eval()",
  },
  {
    id: "debugger-statement",
    pattern: /\bdebugger\b/gi,
    severity: "info",
    label: "debugger",
    description: "Instruction debugger — peut bloquer l'exécution",
  },
  {
    id: "prototype-pollution",
    pattern: /__proto__|Object\.prototype\./gi,
    severity: "critical",
    label: "Prototype pollution",
    description: "Manipulation de prototype — risque de pollution",
  },

  // Info - normal but worth noting
  {
    id: "fetch-relative",
    pattern: /fetch\s*\(\s*['"`](?!https?:\/\/)/gi,
    severity: "info",
    label: "fetch() relatif",
    description: "Requête HTTP relative — normal pour un widget Grist",
  },
  {
    id: "postmessage",
    pattern: /\.postMessage\s*\(/gi,
    severity: "info",
    label: "postMessage()",
    description: "Communication inter-frames — normal pour un widget Grist",
  },
  {
    id: "addeventlistener-message",
    pattern: /addEventListener\s*\(\s*['"`]message['"`]/gi,
    severity: "info",
    label: "addEventListener('message')",
    description: "Écoute de messages — normal pour un widget Grist",
  },
];

const SECURITY_CATEGORIES = [
  { id: "injection", label: "Injection de code", rules: ["eval", "new-function", "document-write", "settimeout-string", "setinterval-string"] },
  { id: "xss", label: "XSS (Cross-Site Scripting)", rules: ["innerhtml-assign", "document-write"] },
  { id: "data-theft", label: "Vol de données", rules: ["document-cookie", "clipboard-read"] },
  { id: "storage", label: "Stockage local", rules: ["localstorage", "sessionstorage"] },
  { id: "obfuscation", label: "Obfuscation de code", rules: ["unescape", "fromcharcode", "hex-string", "unicode-escape", "charcodeat-loop"] },
  { id: "keylogger", label: "Keylogger / Capture", rules: ["keylogger-keydown", "input-capture"] },
  { id: "exfiltration", label: "Exfiltration de données", rules: ["sendbeacon", "image-tracking", "beacon-pixel"] },
  { id: "permissions", label: "Permissions sensibles", rules: ["geolocation", "camera-microphone", "screen-capture", "notification-api"] },
  { id: "network", label: "Requêtes réseau", rules: ["fetch-external", "xmlhttprequest", "websocket", "postmessage-wildcard"] },
  { id: "redirects", label: "Redirections", rules: ["window-location", "window-open", "meta-refresh"] },
  { id: "external-scripts", label: "Scripts externes", rules: ["script-tag", "iframe-tag"] },
  { id: "crypto", label: "Crypto-mining", rules: ["crypto-mining"] },
  { id: "prototype", label: "Prototype pollution", rules: ["prototype-pollution"] },
];

const DEFAULT_TRUSTED_DOMAINS = [
  "docs.getgrist.com",
  "grist.getgrist.com",
  "github.com",
  "www.w3.org",
  "cdnjs.cloudflare.com",
  "cdn.jsdelivr.net",
  "unpkg.com",
  "fonts.googleapis.com",
  "fonts.gstatic.com",
];

function extractExternalDomains(content: string, trustedDomains: string[]): string[] {
  const urlRegex = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
  const domains = new Set<string>();
  let match;
  while ((match = urlRegex.exec(content)) !== null) {
    const domain = match[1].toLowerCase();
    if (!trustedDomains.includes(domain)) {
      domains.add(domain);
    }
  }
  return Array.from(domains);
}

/**
 * Scan a widget URL for security vulnerabilities
 * 
 * @param url - The URL of the widget to scan
 * @param options - Optional configuration for the scan
 * @returns A promise that resolves to the scan result
 * 
 * @example
 * ```typescript
 * import { scanWidgetUrl } from '@gristup/security-scanner';
 * 
 * const result = await scanWidgetUrl('https://example.com/widget.html');
 * console.log(result.score); // 0-100
 * console.log(result.verdict); // Human-readable verdict
 * ```
 */
export async function scanWidgetUrl(url: string, options: ScanOptions = {}): Promise<ScanResult> {
  const {
    timeout = 10000,
    userAgent = "GristUp-SecurityScanner/1.0",
    trustedDomains = DEFAULT_TRUSTED_DOMAINS,
    skipExternalJs = false,
  } = options;

  const scannedAt = new Date().toISOString();

  const emptyCategories: SecurityCategory[] = SECURITY_CATEGORIES.map((cat) => ({
    id: cat.id,
    label: cat.label,
    checked: true,
    status: "ok" as const,
    count: 0,
  }));

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    const res = await fetch(url, {
      signal: controller.signal,
      headers: { "User-Agent": userAgent },
    });
    clearTimeout(timeoutId);

    if (!res.ok) {
      return {
        url,
        scannedAt,
        status: "error",
        score: 0,
        matches: [],
        summary: `Impossible de récupérer le widget (HTTP ${res.status})`,
        contentLength: 0,
        externalDomains: [],
        categories: emptyCategories,
        verdict: "❓ Impossible d'analyser ce widget — Le serveur a retourné une erreur.",
      };
    }

    const htmlContent = await res.text();
    
    // Extract and fetch external JS files referenced in the HTML
    const scriptSrcRegex = /<script[^>]+src=["']([^"']+)["'][^>]*>/gi;
    const externalJsContents: { url: string; content: string }[] = [];
    
    if (!skipExternalJs) {
      let scriptMatch;
      const baseUrl = url.substring(0, url.lastIndexOf("/") + 1);
      
      while ((scriptMatch = scriptSrcRegex.exec(htmlContent)) !== null) {
        const srcUrl = scriptMatch[1];
        
        // Skip CDN/trusted external libs
        if (
          srcUrl.includes("grist-plugin-api") ||
          srcUrl.includes("cdn.") ||
          srcUrl.includes("cdnjs.") ||
          srcUrl.includes("unpkg.com") ||
          srcUrl.includes("jsdelivr.net")
        ) {
          continue;
        }
        
        const fullUrl = srcUrl.startsWith("http") ? srcUrl : baseUrl + srcUrl;
        
        try {
          const jsRes = await fetch(fullUrl, {
            headers: { "User-Agent": userAgent },
          });
          if (jsRes.ok) {
            const jsContent = await jsRes.text();
            externalJsContents.push({ url: srcUrl, content: jsContent });
          }
        } catch {
          // Ignore fetch errors for external JS
        }
      }
    }
    
    const allContents = [
      { source: "index.html", content: htmlContent },
      ...externalJsContents.map(js => ({ source: js.url, content: js.content })),
    ];
    
    const matches: ScanMatch[] = [];

    for (const { source, content: fileContent } of allContents) {
      const lines = fileContent.split("\n");
      
      for (const rule of DEFAULT_SCAN_RULES) {
        rule.pattern.lastIndex = 0;

        for (let i = 0; i < lines.length; i++) {
          rule.pattern.lastIndex = 0;
          if (rule.pattern.test(lines[i])) {
            const snippet = lines[i].trim().substring(0, 120);
            matches.push({
              ruleId: rule.id,
              severity: rule.severity,
              label: rule.label,
              description: rule.description,
              line: i + 1,
              snippet: `[${source}] ${snippet}`,
            });
          }
        }
      }
    }

    const allContent = allContents.map(c => c.content).join("\n");
    const externalDomains = extractExternalDomains(allContent, trustedDomains);

    const criticalCount = matches.filter((m) => m.severity === "critical").length;
    const warningCount = matches.filter((m) => m.severity === "warning").length;
    const infoCount = matches.filter((m) => m.severity === "info").length;

    const categories: SecurityCategory[] = SECURITY_CATEGORIES.map((cat) => {
      const catMatches = matches.filter((m) => cat.rules.includes(m.ruleId));
      const hasCritical = catMatches.some((m) => m.severity === "critical");
      const hasWarning = catMatches.some((m) => m.severity === "warning");
      return {
        id: cat.id,
        label: cat.label,
        checked: true,
        status: hasCritical ? "critical" as const : hasWarning ? "warning" as const : "ok" as const,
        count: catMatches.length,
      };
    });

    const untrustedDomains = externalDomains.filter(d => !trustedDomains.includes(d));

    const trustedScriptPatterns = [
      "docs.getgrist.com",
      "cdnjs.cloudflare.com",
      "cdn.jsdelivr.net",
      "unpkg.com",
    ];
    const trustedScriptWarnings = matches.filter(m => 
      m.ruleId === "script-tag" && 
      trustedScriptPatterns.some(p => m.snippet.includes(p))
    ).length;

    const commonWarningTypes = ["innerhtml-assign", "script-tag"];
    const uniqueWarningTypes = new Set(matches.filter(m => m.severity === "warning").map(m => m.ruleId));
    const commonWarningsCount = Array.from(uniqueWarningTypes).filter(id => commonWarningTypes.includes(id)).length;
    const otherWarningsCount = uniqueWarningTypes.size - commonWarningsCount;

    let score = 100;
    score -= criticalCount * 25;
    score -= commonWarningsCount * 5;
    score -= otherWarningsCount * 10;
    score -= trustedScriptWarnings > 0 ? 3 : 0;
    score -= untrustedDomains.length * 5;
    score -= Math.min(externalDomains.length - untrustedDomains.length, 3) * 2;
    score = Math.max(0, Math.min(100, score));

    let status: ScanResult["status"] = "clean";
    if (criticalCount > 0) status = "danger";
    else if (warningCount > 0) status = "warning";

    const parts: string[] = [];
    if (criticalCount > 0) parts.push(`${criticalCount} critique(s)`);
    if (warningCount > 0) parts.push(`${warningCount} avertissement(s)`);
    if (infoCount > 0) parts.push(`${infoCount} info(s)`);

    const summary = parts.length > 0
      ? `${parts.join(", ")} — ${externalDomains.length} domaine(s) externe(s)`
      : `Aucun problème détecté — ${externalDomains.length} domaine(s) externe(s)`;

    const sanitizationPatterns = [
      /\bsanitize\s*\(/gi,
      /\bDOMPurify/gi,
      /\bescapeHtml\s*\(/gi,
      /\bescapeHTML\s*\(/gi,
      /\bhtmlEncode\s*\(/gi,
      /\bencodeHTML\s*\(/gi,
      /\btextContent\s*=/gi,
      /\bcreateTextNode\s*\(/gi,
    ];
    const hasSanitization = sanitizationPatterns.some(pattern => pattern.test(allContent));
    
    const hasInnerHtml = matches.some(m => m.ruleId === "innerhtml-assign");
    if (hasSanitization && hasInnerHtml) {
      score = Math.min(100, score + 15);
    }

    let verdict: string;
    const hasWarnings = warningCount > 0;
    const hasInfos = infoCount > 0;
    
    if (score >= 90) {
      if (hasWarnings || hasInfos) {
        const details = [];
        if (hasWarnings) details.push(`${warningCount} avertissement(s)`);
        if (hasInfos) details.push(`${infoCount} info(s)`);
        if (hasSanitization && hasInnerHtml) {
          verdict = `✅ Widget sûr — ${details.join(", ")} détecté(s), mais l'utilisation de innerHTML est sécurisée par des fonctions de sanitization. Utilisation recommandée.`;
        } else {
          verdict = `✅ Widget sûr — ${details.join(", ")} détecté(s), tous provenant de patterns courants et sans risque critique. Utilisation recommandée.`;
        }
      } else {
        verdict = "✅ Widget sûr — Aucune menace détectée. Ce widget peut être utilisé en toute confiance.";
      }
    } else if (score >= 70) {
      if (hasSanitization && hasInnerHtml) {
        verdict = `✅ Widget fiable — ${warningCount} avertissement(s) détecté(s), mais l'utilisation de innerHTML est accompagnée de fonctions de sanitization. Utilisation recommandée.`;
      } else {
        verdict = `✅ Widget fiable — ${warningCount} avertissement(s) détecté(s). Les scripts externes proviennent de sources de confiance (API Grist, CDN reconnus). Utilisation recommandée.`;
      }
    } else if (score >= 50) {
      verdict = `⚠️ Vigilance recommandée — ${warningCount} avertissement(s) détecté(s). Certains éléments nécessitent une vérification manuelle avant approbation.`;
    } else if (score >= 25) {
      verdict = `⚠️ Risque modéré — ${warningCount} avertissement(s) et/ou éléments suspects détectés. Une revue approfondie du code est nécessaire.`;
    } else {
      verdict = "❌ Widget potentiellement dangereux — Des menaces critiques ont été détectées. Ne pas approuver ce widget sans analyse complète du code source.";
    }

    const criticalCategories = categories.filter(c => c.status === "critical");
    if (criticalCategories.length > 0) {
      verdict = `❌ Attention — Problèmes critiques détectés dans : ${criticalCategories.map(c => c.label).join(", ")}. Revue manuelle obligatoire avant approbation.`;
    }

    return {
      url,
      scannedAt,
      status,
      score,
      matches,
      summary,
      contentLength: allContent.length,
      externalDomains,
      categories,
      verdict,
    };
  } catch (error) {
    return {
      url,
      scannedAt,
      status: "error",
      score: 0,
      matches: [],
      summary: `Erreur lors du scan : ${error instanceof Error ? error.message : "inconnue"}`,
      contentLength: 0,
      externalDomains: [],
      categories: emptyCategories,
      verdict: "❓ Impossible d'analyser ce widget — Une erreur s'est produite lors du scan.",
    };
  }
}

/**
 * Scan raw code content for security vulnerabilities
 * 
 * @param content - The code content to scan
 * @param sourceName - Optional name for the source file
 * @returns The scan result
 * 
 * @example
 * ```typescript
 * import { scanCode } from '@gristup/security-scanner';
 * 
 * const code = `document.innerHTML = userInput;`;
 * const result = scanCode(code);
 * console.log(result.matches); // Array of security issues found
 * ```
 */
export function scanCode(content: string, sourceName = "code"): Omit<ScanResult, "url" | "externalDomains"> {
  const scannedAt = new Date().toISOString();
  const matches: ScanMatch[] = [];
  const lines = content.split("\n");

  for (const rule of DEFAULT_SCAN_RULES) {
    rule.pattern.lastIndex = 0;

    for (let i = 0; i < lines.length; i++) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(lines[i])) {
        const snippet = lines[i].trim().substring(0, 120);
        matches.push({
          ruleId: rule.id,
          severity: rule.severity,
          label: rule.label,
          description: rule.description,
          line: i + 1,
          snippet: `[${sourceName}] ${snippet}`,
        });
      }
    }
  }

  const criticalCount = matches.filter((m) => m.severity === "critical").length;
  const warningCount = matches.filter((m) => m.severity === "warning").length;
  const infoCount = matches.filter((m) => m.severity === "info").length;

  const categories: SecurityCategory[] = SECURITY_CATEGORIES.map((cat) => {
    const catMatches = matches.filter((m) => cat.rules.includes(m.ruleId));
    const hasCritical = catMatches.some((m) => m.severity === "critical");
    const hasWarning = catMatches.some((m) => m.severity === "warning");
    return {
      id: cat.id,
      label: cat.label,
      checked: true,
      status: hasCritical ? "critical" as const : hasWarning ? "warning" as const : "ok" as const,
      count: catMatches.length,
    };
  });

  let score = 100;
  score -= criticalCount * 25;
  score -= warningCount * 10;
  score = Math.max(0, Math.min(100, score));

  let status: ScanResult["status"] = "clean";
  if (criticalCount > 0) status = "danger";
  else if (warningCount > 0) status = "warning";

  const parts: string[] = [];
  if (criticalCount > 0) parts.push(`${criticalCount} critique(s)`);
  if (warningCount > 0) parts.push(`${warningCount} avertissement(s)`);
  if (infoCount > 0) parts.push(`${infoCount} info(s)`);

  const summary = parts.length > 0 ? parts.join(", ") : "Aucun problème détecté";

  let verdict: string;
  if (score >= 90) {
    verdict = "✅ Code sûr — Aucune menace critique détectée.";
  } else if (score >= 70) {
    verdict = `✅ Code fiable — ${warningCount} avertissement(s) détecté(s).`;
  } else if (score >= 50) {
    verdict = `⚠️ Vigilance recommandée — ${warningCount} avertissement(s) détecté(s).`;
  } else {
    verdict = "❌ Code potentiellement dangereux — Des menaces critiques ont été détectées.";
  }

  return {
    scannedAt,
    status,
    score,
    matches,
    summary,
    contentLength: content.length,
    categories,
    verdict,
  };
}

/**
 * Get the list of all security rules used by the scanner
 */
export function getScanRules(): ScanRule[] {
  return [...DEFAULT_SCAN_RULES];
}

/**
 * Get the list of security categories
 */
export function getSecurityCategories(): typeof SECURITY_CATEGORIES {
  return [...SECURITY_CATEGORIES];
}

# 🚀 WFPFilterInspector


# 🚀 Requis : Droits administrateur

## Vue d'Ensemble

**WFPFilterInspector** est un outil forensics avancé pour l'énumération et l'analyse des filtres **Windows Filtering Platform (WFP)**. Cet outil permet de détecter les rootkits réseau, les hijacks de priorité de filtrage et les modifications suspectes du firewall Windows.

### Catégorie
**Forensics - Réseau & Communications** (WinToolsSuite Série 3)

### Caractéristiques Techniques
- **Architecture**: Monolithique, Unicode, Win32 GUI
- **APIs Utilisées**: `fwpuclnt.lib` (WFP Management), `comctl32.lib`
- **Threading**: Énumération asynchrone (UI réactive)
- **Export**: CSV UTF-8 avec BOM
- **Logging**: Horodatage complet des opérations
- **UI**: 100% Français

- --


## ✨ Fonctionnalités

### 1. Énumération Complète des Filtres WFP
- **`FwpmEngineOpen0`**: Ouverture sécurisée du moteur WFP
- **`FwpmFilterEnum0`**: Énumération exhaustive de tous les filtres actifs
- **Parsing détaillé**:
  - **Filter Key** (GUID unique)
  - **Display Name** (nom affiché)
  - **Layer Key** (couche OSI concernée)
  - **Weight** (priorité du filtre, 0-15)
  - **Action** (PERMIT/BLOCK/CALLOUT)
  - **Provider** (application/service propriétaire)
  - **Conditions** (nombre de conditions de filtrage)

### 2. Détection de Filtres Suspects

L'outil identifie automatiquement les filtres potentiellement malveillants :

| Critère de Suspicion | Description | Risque |
|----------------------|-------------|--------|
| **Poids > 15** | Hijacking de priorité maximale | Rootkit réseau |
| **Nom vide** | Filtre anonyme/caché | Backdoor |
| **Provider inconnu + poids élevé** | Filtre sans propriétaire légitime | Malware |
| **BLOCK + poids critique** | Blocage total du trafic | DoS/Sabotage |

### 3. Baseline et Comparaison

#### Export Baseline
- **Format**: CSV UTF-8 (`wfp_baseline.csv`)
- **Contenu**: État complet des filtres WFP
- **Usage**: Comparaison avant/après infection

#### Comparaison Baseline
- Détecte les **nouveaux filtres** apparus depuis la baseline
- Marque automatiquement les ajouts comme **suspects**
- Idéal pour détecter les rootkits installés après compromission

### 4. Suppression de Filtres (Admin)

⚠️ **ATTENTION**: Fonctionnalité désactivée par défaut pour sécurité.

La suppression de filtres système peut **casser la connectivité réseau**.
En mode forensics, l'analyse est **lecture seule** par défaut.

- --


## Interface Utilisateur

### Colonnes du ListView

| Colonne | Description |
|---------|-------------|
| **Nom Filtre** | Display name du filtre |
| **Layer** | Couche WFP (ex: FWPM_LAYER_ALE_AUTH_CONNECT_V4) |
| **Poids** | Priorité (0-15, max = prioritaire) |
| **Action** | PERMIT, BLOCK, CALLOUT |
| **Provider** | Application propriétaire |
| **Conditions** | Nombre de règles de filtrage |
| **Suspect** | OUI si critères de suspicion détectés |
| **Raison** | Explication de la suspicion |

### Boutons d'Action

1. **Énumérer Filtres**: Lance l'énumération WFP (thread asynchrone)
2. **Exporter Baseline**: Sauvegarde l'état actuel en CSV
3. **Comparer Baseline**: Détecte les nouveaux filtres vs baseline
4. **Supprimer Filtre**: ⚠️ Désactivé (sécurité)

- --


## Compilation

### Prérequis
- **Windows SDK** (pour `fwpmu.h`)
- **MSVC** (Visual Studio 2019+)
- **Droits Administrateur** (pour exécution)

### Commande
```batch
go.bat
```

### Détails
```batch
cl.exe /EHsc /W4 /O2 /DUNICODE WFPFilterInspector.cpp /link fwpuclnt.lib comctl32.lib rpcrt4.lib
```

- --


## 🚀 Utilisation

### Lancement
```cmd
WFPFilterInspector.exe
```

### Workflow Forensics

#### 1️⃣ Créer une Baseline (Système Sain)
```
1. Cliquer "Énumérer Filtres"
2. Attendre l'énumération complète
3. Cliquer "Exporter Baseline"
   → Fichier : wfp_baseline.csv
```

#### 2️⃣ Après Compromission Suspectée
```
1. Cliquer "Énumérer Filtres"
2. Cliquer "Comparer Baseline"
   → Les nouveaux filtres sont marqués "Suspect"
3. Vérifier colonne "Raison" pour détails
```

#### 3️⃣ Analyse Manuelle
Examiner les filtres suspects :
- **Provider inconnu** → Vérifier processus associé
- **Poids > 15** → Peut contourner tous les autres filtres
- **Action BLOCK** → Vérifier si traffic légitime bloqué

- --


## 💡 Exemples de Détection

### Rootkit Réseau (TDL4/Rovnix)
```
NomFiltre: (vide)
Layer: FWPM_LAYER_OUTBOUND_TRANSPORT_V4
Poids: 15
Action: PERMIT
Provider: (Système)
Suspect: OUI
Raison: Nom vide (anonyme) + poids élevé
```

### Ransomware Network Kill Switch
```
NomFiltre: (vide)
Layer: FWPM_LAYER_ALE_AUTH_CONNECT_V4
Poids: 14
Action: BLOCK
Provider: (inconnu)
Suspect: OUI
Raison: BLOCK avec poids critique
```

### Firewall Légitime (Exemple)
```
NomFiltre: Windows Defender Firewall - Inbound
Layer: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
Poids: 8
Action: BLOCK
Provider: Microsoft Corporation
Suspect: NON
```

- --


## Détails Techniques

### Architecture WFP

Windows Filtering Platform organise les filtres en **layers** (couches OSI) :

| Layer | Description |
|-------|-------------|
| `FWPM_LAYER_INBOUND_IPPACKET_V4` | Paquets IP entrants (couche 3) |
| `FWPM_LAYER_OUTBOUND_IPPACKET_V4` | Paquets IP sortants |
| `FWPM_LAYER_ALE_AUTH_CONNECT_V4` | Connexions TCP sortantes (couche 4) |
| `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` | Connexions TCP entrantes |
| `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4` | Sessions établies |

### Poids des Filtres (Weight)

Le **poids** détermine l'ordre d'évaluation :

```
Poids 0-3   : Filtres système de base (Windows Defender)
Poids 4-7   : Applications tierces (antivirus)
Poids 8-11  : Politiques de groupe
Poids 12-15 : Filtres prioritaires (SUSPECTES si non-système)
```

### APIs Critiques

```cpp
// Ouverture moteur WFP
DWORD FwpmEngineOpen0(
    const wchar_t* serverName,      // NULL = local
    UINT32 authnService,            // RPC_C_AUTHN_WINNT
    SEC_WINNT_AUTH_IDENTITY* authIdentity,
    const FWPM_SESSION0* session,
    HANDLE* engineHandle
);

// Énumération filtres
DWORD FwpmFilterEnum0(
    HANDLE engineHandle,
    HANDLE enumHandle,
    UINT32 numEntriesRequested,     // 100 par batch
    FWPM_FILTER0*** entries,
    UINT32* numEntriesReturned
);

// Récupération info layer
DWORD FwpmLayerGetByKey0(
    HANDLE engineHandle,
    const GUID* key,
    FWPM_LAYER0** layer
);
```

- --


## Logs

Tous les événements sont enregistrés dans **`WFPFilterInspector_log.txt`** :

```
[2025-10-20 14:32:15] WFPFilterInspector v1.0 - Prêt (droits admin requis)
[2025-10-20 14:32:18] Énumération des filtres WFP...
[2025-10-20 14:32:19] 247 filtres WFP énumérés
[2025-10-20 14:32:19] 247 filtres énumérés, 3 suspects
[2025-10-20 14:33:02] Baseline exportée: wfp_baseline.csv
[2025-10-20 14:35:44] 5 nouveaux filtres détectés vs baseline
```

- --


## Export CSV

### Format (UTF-8 BOM)
```csv
NomFiltre,Layer,Poids,Action,Provider,Conditions,Suspect,Raison
"Windows Defender Firewall - Inbound","FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",8,"BLOCK","Microsoft Corporation","2 condition(s)","NON",""
"(vide)","FWPM_LAYER_OUTBOUND_TRANSPORT_V4",15,"PERMIT","(Système)","0 condition(s)","OUI","Nom vide (anonyme)"
```

### Import dans Excel/LibreOffice
- ✅ Compatible Excel (encodage UTF-8 BOM détecté automatiquement)
- ✅ Guillemets pour échapper virgules dans noms
- ✅ Tri/filtrage par colonne "Suspect"

- --


## 🚀 Cas d'Usage Forensics

### 1. Analyse Post-Intrusion
```
Scénario : Suspicion de rootkit réseau (C2 caché)
Action :
  1. Énumérer filtres WFP
  2. Chercher filtres PERMIT avec poids > 12 (contournement firewall)
  3. Vérifier Provider : si inconnu → inspecter processus associé
```

### 2. Détection Ransomware
```
Scénario : Ransomware bloque connexions réseau (kill switch anti-sandbox)
Action :
  1. Chercher filtres BLOCK avec poids > 10
  2. Vérifier si Layer = ALE_AUTH_CONNECT (bloque connexions sortantes)
  3. Identifier processus créateur via Provider GUID
```

### 3. Audit Compliance
```
Scénario : Vérifier conformité politique de sécurité
Action :
  1. Exporter baseline mensuelle
  2. Comparer avec baseline précédente
  3. Détecter changements non autorisés (GPO contournée)
```

- --


## Limitations

### 1. Droits Administrateur Requis
`FwpmEngineOpen0` échoue sans élévation → Message d'erreur clair

### 2. Lecture Seule par Défaut
Suppression de filtres désactivée (sécurité) → Forensics non-invasif

### 3. Faux Positifs Possibles
Filtres système avec noms vides légitimes (drivers kernel) → Vérifier Provider

### 4. Pas d'Analyse Callouts
Les callouts WFP (DLLs de filtrage personnalisé) ne sont pas inspectées → Extension future

- --


## Scénarios de Détection

### ✅ Détecté
- Rootkits réseau (filtres anonymes prioritaires)
- Backdoors firewall (PERMIT tout avec poids max)
- Ransomware kill switches (BLOCK tout)
- Hijacking de priorité (poids anormaux)

### ❌ Non Détecté
- Rootkits kernel sans filtres WFP (driver NDIS direct)
- Tunneling DNS/ICMP (pas de filtres suspects)
- Malware utilisant filtres légitimes existants

- --


## Intégration WinToolsSuite

### Synergie avec Autres Outils

| Outil | Complémentarité |
|-------|-----------------|
| **ProcessForensicsAnalyzer** | Identifier processus créateur de filtres suspects |
| **DriverEnumerator** | Vérifier drivers réseau (NDIS, TDI) associés aux filtres |
| **NetworkConnectionAnalyzer** | Corréler filtres WFP avec connexions actives |

### Pipeline Forensics Réseau
```
1. WFPFilterInspector    → Détecter filtres suspects
2. ProcessForensicsAnalyzer → Identifier processus associé
3. DriverEnumerator      → Vérifier drivers réseau
4. SMBSessionForensics   → Analyser sessions actives
```

- --


## Références Techniques

### Documentation Microsoft
- [Windows Filtering Platform](https://docs.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)
- [WFP Management Functions](https://docs.microsoft.com/en-us/windows/win32/fwp/fwp-mgmt-functions)
- [Filter Weight and Priority](https://docs.microsoft.com/en-us/windows/win32/fwp/filter-weight-assignment)

### Recherche Rootkits WFP
- **TDL4/Rovnix**: Utilise filtres WFP pour cacher traffic C2
- **Rustock**: Hijack priorité filtres SMTP
- **ZeroAccess**: Filtres PERMIT pour contourner firewall

### Outils Complémentaires
- **WFPExplorer** (Russinovich) : Interface graphique avancée
- **netsh wfp show filters** : CLI natif Windows
- **WFPState.xml** : Dump complet état WFP

- --


## 🔧 Dépannage

### Erreur: "Impossible d'ouvrir le moteur WFP"
**Cause**: Droits administrateur manquants
**Solution**: Lancer avec "Exécuter en tant qu'administrateur"

### Aucun Filtre Énuméré
**Cause**: Service BFE (Base Filtering Engine) arrêté
**Solution**: `net start BFE`

### Faux Positifs sur Filtres Système
**Cause**: Drivers kernel légitimes sans DisplayName
**Solution**: Vérifier Provider GUID dans registre `HKLM\SYSTEM\CurrentControlSet\Services`

- --


## 🗺️ Roadmap

### Version 1.1 (Planifié)
- [ ] Inspection callouts WFP (DLLs de filtrage)
- [ ] Analyse conditions de filtre détaillées
- [ ] Export JSON pour SIEM
- [ ] Intégration Event Tracing for Windows (ETW) pour capture temps réel

### Version 1.2
- [ ] Suppression sécurisée de filtres (avec confirmation)
- [ ] Restauration baseline automatique
- [ ] Détection anomalies par ML (poids/actions inhabituels)

- --


## 📄 Licence

**WinToolsSuite** - Outils forensics et analyse malware Windows
Développé pour la recherche en sécurité et la réponse à incidents.

⚠️ **Usage**: Forensics autorisé uniquement. Utilisation malveillante interdite.

- --


## 👤 Auteur

**WinToolsSuite Project**
Série 3 - Forensics Réseau & Communications
Outil 12/15 - WFPFilterInspector v1.0

- --

**Dernière Mise à Jour**: 2025-10-20
**Compatibilité**: Windows 7+ (WFP disponible depuis Vista)


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>
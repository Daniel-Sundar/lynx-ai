import {
  Activity, Ban, BarChart3, FileText, FolderOpen, GraduationCap, History, House, MessageCircleQuestion, Network, ScanSearch, Search, Settings, type LucideIcon,
} from 'lucide-react';

export interface NavItem { to: string; label: string; icon: LucideIcon; staff?: boolean; words: string }

// 'staff' pages need the analyst or admin role; the API enforces the same rule.
// 'words' are other names people may type in the search box.
export const MAIN_NAV: NavItem[] = [
  { to: '/', label: 'Home', icon: House, words: 'check scan link url email message file dashboard' },
  { to: '/history', label: 'History', icon: History, words: 'past checks results scans' },
  { to: '/incidents', label: 'Cases', icon: FolderOpen, words: 'incidents reports problems tickets' },
  { to: '/defense', label: 'Blocked sites', icon: Ban, staff: true, words: 'autonomous defense blocklist unblock ban' },
  { to: '/copilot', label: 'Get help', icon: MessageCircleQuestion, words: 'copilot ai assistant chat question clicked' },
  { to: '/simulator', label: 'Practice', icon: GraduationCap, words: 'simulator training learn' },
];

export const MORE_NAV: NavItem[] = [
  { to: '/stats', label: 'Statistics', icon: BarChart3, staff: true, words: 'dashboard charts numbers overview' },
  { to: '/scanner', label: 'Detailed check', icon: ScanSearch, staff: true, words: 'scanner advanced combined sender threat intelligence' },
  { to: '/intelligence', label: 'Look up an address', icon: Search, staff: true, words: 'threat intel indicator domain ip reputation' },
  { to: '/graph', label: 'Connections', icon: Network, staff: true, words: 'threat graph map relationships' },
  { to: '/behavior', label: 'Account activity', icon: Activity, staff: true, words: 'behavioral monitor anomaly login' },
  { to: '/reports', label: 'Reports', icon: FileText, staff: true, words: 'pdf download export' },
];

export const SETTINGS_NAV: NavItem = { to: '/settings', label: 'Settings', icon: Settings, words: 'profile text size people users password account' };

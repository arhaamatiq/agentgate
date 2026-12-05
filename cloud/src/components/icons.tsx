import type { LucideIcon, LucideProps } from "lucide-react";
import {
  Activity,
  ArrowRight,
  Ban,
  Blocks,
  Bot,
  ChartColumn,
  Check,
  ChevronRight,
  Circle,
  CircleCheck,
  Clock,
  Copy,
  CornerDownLeft,
  Download,
  FolderKanban,
  Gauge,
  KeyRound,
  LayoutDashboard,
  Lock,
  LockOpen,
  Menu,
  Monitor,
  Moon,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Sun,
  Table2,
  Trash2,
  TriangleAlert,
  X,
  Zap,
} from "lucide-react";

// Decorative by default: every icon sits next to text that says the same thing.
function decorative(Icon: LucideIcon, size = 16, stroke = 1.75) {
  const Wrapped = (p: LucideProps) => (
    <Icon size={size} strokeWidth={stroke} aria-hidden="true" focusable="false" {...p} />
  );
  Wrapped.displayName = Icon.displayName;
  return Wrapped;
}

export const CheckIcon = decorative(CircleCheck);
export const BlockIcon = decorative(Ban);
export const WarnIcon = decorative(TriangleAlert);
export const RingIcon = decorative(Circle);
export const PlusIcon = decorative(Plus, 16, 2);
export const LockIcon = decorative(Lock);
export const UnlockIcon = decorative(LockOpen);
export const MenuIcon = decorative(Menu);
export const ArrowRightIcon = decorative(ArrowRight);
export const ShieldIcon = decorative(ShieldCheck);
export const SearchIcon = decorative(Search);
export const SunIcon = decorative(Sun);
export const MoonIcon = decorative(Moon);
export const MonitorIcon = decorative(Monitor);
export const ChevronRightIcon = decorative(ChevronRight);
export const CopyIcon = decorative(Copy, 14);
export const DoneIcon = decorative(Check, 14, 2);
export const DownloadIcon = decorative(Download, 14);
export const CloseIcon = decorative(X);
export const PauseIcon = decorative(Pause);
export const PlayIcon = decorative(Play);
export const EditIcon = decorative(Pencil, 14);
export const TrashIcon = decorative(Trash2, 14);
export const RefreshIcon = decorative(RefreshCw, 14);
export const EnterIcon = decorative(CornerDownLeft, 14);
export const ClockIcon = decorative(Clock);
export const GaugeIcon = decorative(Gauge);
export const ZapIcon = decorative(Zap);
export const KeyIcon = decorative(KeyRound);
export const ChartIcon = decorative(ChartColumn, 14);
export const TableIcon = decorative(Table2, 14);

// Navigation
export const OverviewIcon = decorative(LayoutDashboard);
export const ActivityIcon = decorative(Activity);
export const ProjectsIcon = decorative(FolderKanban);
export const AgentsIcon = decorative(Bot);
export const PoliciesIcon = decorative(ShieldCheck);
export const NodesIcon = decorative(Server);
export const IntegrationsIcon = decorative(Blocks);

/** The product mark: a gate. */
export function LogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false" className="logo-mark">
      <defs>
        <linearGradient id="ag-logo" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#8b7bff" />
          <stop offset="1" stopColor="#4f3fd6" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="9" fill="url(#ag-logo)" />
      <path
        d="M10 23V13.5a6 6 0 0 1 12 0V23"
        fill="none"
        stroke="#fff"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <path d="M10 18h12" stroke="#fff" strokeOpacity="0.55" strokeWidth="2.4" strokeLinecap="round" />
    </svg>
  );
}

import type { ReactNode, SVGProps } from "react";

// Decorative by default: every icon sits next to text that says the same thing.
function Svg({ children, ...rest }: SVGProps<SVGSVGElement> & { children: ReactNode }) {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      {...rest}
    >
      {children}
    </svg>
  );
}

type P = SVGProps<SVGSVGElement>;

export const CheckIcon = (p: P) => (
  <Svg {...p}>
    <circle cx="8" cy="8" r="6.25" />
    <path d="M5.2 8.2l1.9 1.9 3.7-4" />
  </Svg>
);
export const BlockIcon = (p: P) => (
  <Svg {...p}>
    <circle cx="8" cy="8" r="6.25" />
    <path d="M3.7 3.7l8.6 8.6" />
  </Svg>
);
export const WarnIcon = (p: P) => (
  <Svg {...p}>
    <path d="M8 2.2l6.2 10.9H1.8L8 2.2z" />
    <path d="M8 6.6v3M8 11.4v.1" />
  </Svg>
);
export const DotIcon = (p: P) => (
  <Svg {...p}>
    <circle cx="8" cy="8" r="3" fill="currentColor" stroke="none" />
  </Svg>
);
export const RingIcon = (p: P) => (
  <Svg {...p}>
    <circle cx="8" cy="8" r="3.5" />
  </Svg>
);
export const PlusIcon = (p: P) => (
  <Svg {...p}>
    <path d="M8 3.2v9.6M3.2 8h9.6" />
  </Svg>
);
export const LockIcon = (p: P) => (
  <Svg {...p}>
    <rect x="3.2" y="7.2" width="9.6" height="6.4" rx="1.4" />
    <path d="M5.4 7.2V5.4a2.6 2.6 0 015.2 0v1.8" />
  </Svg>
);
export const MenuIcon = (p: P) => (
  <Svg {...p}>
    <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" />
  </Svg>
);
export const ArrowRightIcon = (p: P) => (
  <Svg {...p}>
    <path d="M3 8h10M9.2 4.2L13 8l-3.8 3.8" />
  </Svg>
);
export const ShieldIcon = (p: P) => (
  <Svg {...p}>
    <path d="M8 1.8l5 2v4c0 3-2 5.3-5 6.4-3-1.100-5-3.400-5-6.400v-4l5-2z" />
    <path d="M5.9 8.100l1.500 1.500 2.800-3" />
  </Svg>
);

import { useEffect, useRef, useState } from 'react';
import { MoreVertical } from 'lucide-react';

export interface ConfigMenuOption {
  id: string;
  label: string;
  description?: string;
  danger?: boolean;
  disabled?: boolean;
  onSelect: () => void;
}

interface ConfigMoreMenuProps {
  ariaLabel: string;
  title?: string;
  items: ConfigMenuOption[];
  buttonClassName?: string;
  testId?: string;
}

export function ConfigMoreMenu({
  ariaLabel,
  title = 'شخصی‌سازی و ابزارها',
  items,
  buttonClassName,
  testId,
}: ConfigMoreMenuProps) {
  const [open, setOpen] = useState(false);
  const [alignRightEdge, setAlignRightEdge] = useState(false);
  const [openUpward, setOpenUpward] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  const toggleMenu = () => {
    setOpen((prev) => {
      const next = !prev;
      if (next && rootRef.current && typeof window !== 'undefined') {
        const rect = rootRef.current.getBoundingClientRect();
        const menuWidth = 240;
        const menuMaxHeight = Math.min(320, Math.max(120, items.length * 46 + 44));
        const spaceRight = window.innerWidth - rect.left;
        const spaceLeft = rect.right;
        setAlignRightEdge(spaceRight < menuWidth + 12 && spaceLeft >= spaceRight);
        const spaceBelow = window.innerHeight - rect.bottom;
        const spaceAbove = rect.top;
        setOpenUpward(spaceBelow < menuMaxHeight && spaceAbove > spaceBelow);
      }
      return next;
    });
  };

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: MouseEvent | TouchEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('touchstart', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('touchstart', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open]);

  return (
    <div ref={rootRef} className={`relative inline-block shrink-0 ${open ? 'z-50' : ''}`}>
      <button
        type="button"
        data-testid={testId}
        aria-label={ariaLabel}
        title={title}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={toggleMenu}
        className={
          buttonClassName ||
          'inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600'
        }
      >
        <MoreVertical className="h-4 w-4" aria-hidden="true" />
      </button>

      {open && (
        <div
          role="menu"
          aria-label={ariaLabel}
          className={`absolute ${alignRightEdge ? 'right-0' : 'left-0'} ${
            openUpward ? 'bottom-full mb-1.5' : 'top-full mt-1.5'
          } z-50 w-60 max-w-[calc(100vw-2rem)] rounded-xl border border-slate-200 bg-white p-1.5 shadow-lg text-right`}
        >
          <div className="px-2.5 py-1.5 text-[11px] font-bold text-slate-500 border-b border-slate-100 mb-1">
            {title}
          </div>
          <div className="space-y-0.5 max-h-72 overflow-y-auto">
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                role="menuitem"
                disabled={item.disabled}
                onClick={() => {
                  if (item.disabled) return;
                  setOpen(false);
                  item.onSelect();
                }}
                className={`w-full rounded-lg px-2.5 py-2 text-right transition-colors disabled:opacity-45 disabled:cursor-not-allowed ${
                  item.danger
                    ? 'text-red-700 hover:bg-red-50'
                    : 'text-slate-800 hover:bg-teal-50/70 hover:text-teal-900'
                }`}
              >
                <span className="block text-xs font-semibold">{item.label}</span>
                {item.description && (
                  <span className="block text-[10.5px] text-slate-500 mt-0.5">{item.description}</span>
                )}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

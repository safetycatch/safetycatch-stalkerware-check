import { t, tk } from '../i18n/index.ts';
import { LINKS, type LinkId } from '../i18n/links.ts';

// Checks a person can do by hand for what adb cannot see: messaging accounts linked to another
// device, Google account sessions, location sharing, trackers, iPhone sharing, shared passwords.
// Shown in every report and by `safetycatch-phone checklist` (no phone or adb needed).

interface ChecklistItem {
  id: string;
  title: string;
  steps: string;
  link?: { id: LinkId; label: string; url: string };
}

export interface AccountChecklist {
  heading: string;
  intro: string;
  caution: string;
  items: ChecklistItem[];
}

const ITEMS: ReadonlyArray<readonly [string, LinkId | null]> = [
  ['messaging', 'whatsappLinked'],
  ['google', 'googleDevices'],
  ['location', 'mapsSharing'],
  ['findhub', 'findHubSharing'],
  ['trackers', 'unknownTrackers'],
  ['iphone', 'appleSafetyCheck'],
  ['passwords', 'nnedvPlan'],
];

export function accountChecklist(): AccountChecklist {
  return {
    heading: t('checklist.heading'),
    intro: t('checklist.intro'),
    caution: t('checklist.caution'),
    items: ITEMS.map(([id, link]) => {
      const item: ChecklistItem = { id, title: tk(`checklist.${id}.title`), steps: tk(`checklist.${id}.steps`) };
      if (link !== null) item.link = { id: link, label: tk(`link.${link}`), url: LINKS[link] };
      return item;
    }),
  };
}

// English message catalog: every user-facing string lives here.
// Style: short sentences, plain words (about a 12-year-old's reading level),
// say what happened, why it matters, and what to do next. Never call an app
// "spyware" or "stalkerware" unless it matched a published indicator list.
// Placeholders look like {name}.

export const en = {
  'app.name': 'SafetyCatch Phone',

  // Severity and confidence
  'severity.safe': 'Good sign',
  'severity.low': 'Low',
  'severity.medium': 'Medium',
  'severity.high': 'High',
  'severity.critical': 'Critical',
  'severity.tag.safe': 'GOOD',
  'severity.tag.low': 'LOW',
  'severity.tag.medium': 'MEDIUM',
  'severity.tag.high': 'HIGH',
  'severity.tag.critical': 'CRITICAL',
  'confidence.indicator': 'Matches a published stalkerware list',
  'confidence.heuristic': 'Warning sign, not proof',

  // Report structure
  'report.title': 'Phone check report',
  'report.generated': 'Made by {tool} {version} on {date}.',
  'report.device': 'Phone: {device}',
  'report.deviceUnknown': 'Phone: details not available',
  'report.android': 'Android {version} (SDK {sdk}), security update {patch}',
  'report.snapshotSource': 'Checked from a saved snapshot: {path}',
  'report.liveSource': 'Checked directly from the connected phone.',
  'report.summaryHeading': 'Summary',
  'report.appsHeading': 'Apps to look at',
  'report.appsNone': 'No apps were flagged.',
  'report.deviceHeading': 'Phone settings to look at',
  'report.deviceNone': 'No phone settings were flagged.',
  'report.goodHeading': 'Good signs',
  'report.notCheckedHeading': 'What we could not check',
  'report.notCheckedNone': 'Every check could run.',
  'report.afterHeading': 'After the check',
  'report.aboutHeading': 'About this check',
  'report.limitsHeading': 'What this check cannot see',
  'report.helpHeading': 'Where to get help',
  'report.whatLabel': 'What we found',
  'report.whyLabel': 'Why it matters',
  'report.nextLabel': 'What you can do',
  'report.detailsLabel': 'Details',
  'report.appSource': 'Installed from: {source}',
  'report.moreInfo': 'More information',
  'report.overall': 'Overall: {severity}',
  'report.overallNone': 'Overall: no warning signs found in the checks we could run',
  'report.overallIncomplete': 'Overall: not checked. The list of apps on the phone could not be read, so most checks could not run.',
  'severity.tag.incomplete': 'NOT CHECKED',
  'severity.tag.none': 'NONE FOUND',
  'report.htmlTitle': 'Phone check report ({date})',
  'report.skipLink': 'Skip to summary',

  // Safety section (always first)
  'safety.heading': 'Your safety comes first',
  'safety.intro': 'If you think someone is watching your phone, please read this before you change anything.',
  'safety.alert':
    'Removing an app or changing a setting can alert the person who installed it, and that could make things more dangerous. Nothing in this report has to be fixed right now.',
  'safety.plan': 'Make a safety plan first, ideally with a trained advocate. The links below can help you find one.',
  'safety.evidence':
    'Keep evidence. Save this report, and the snapshot folder if you made one, somewhere the other person cannot get to. Write down dates and anything unusual. If you photograph the screen, use a different device.',
  'safety.device':
    'Use a safer device to look for help. A phone that is being watched may show your searches, calls and messages to someone else. Use a device the other person has never had in their hands.',
  'safety.computer': 'This report is saved on this computer. Anyone who can use this computer may be able to open it.',
  'safety.danger': 'If you are in immediate danger, call your local emergency number.',
  'safety.tool': 'This tool only reads information. It did not change, remove or install anything on the phone, and it wrote nothing to the phone.',
  'safety.notProof':
    'No tool can prove a phone is safe. Many monitoring tools are not on any list, and someone can also watch you through shared accounts (such as Google or iCloud) instead of an app. Trust your instincts.',

  // Help links
  'link.casGetHelp': 'Coalition Against Stalkerware: find support organisations by country',
  'link.casSurvivors': 'Coalition Against Stalkerware: information for survivors',
  'link.lila': 'Lila.help: helplines around the world (Global Network of Women’s Shelters)',
  'link.wave': 'WAVE: find support services in Europe',
  'link.nnedv': 'NNEDV Safety Net: technology safety for survivors',
  'link.nnedvSpyware': 'NNEDV Safety Net: phone stalkerware and safety',
  'link.nnedvPlan': 'NNEDV Safety Net: technology safety plan',
  'link.nnedvDocs': 'NNEDV Safety Net: tips for documenting evidence',
  'link.ceta': 'Clinic to End Tech Abuse (Cornell): guides for checking phones and accounts',
  'link.hotline': 'National Domestic Violence Hotline (USA): chat, text or call',
  'link.refuge': 'Refuge Tech Safety (UK): guides to secure your phone',
  'link.whatsappLinked': 'WhatsApp Help: about linked devices',
  'link.googleDevices': 'Google Account Help: see devices with account access',
  'link.mapsSharing': 'Google Maps Help: share your location, and stop sharing',
  'link.unknownTrackers': 'Android Help: unknown tracker alerts and manual scan',
  'link.findHubSharing': 'Android Help: share and manage devices with Find Hub',
  'link.appleSafetyCheck': 'Apple Personal Safety: Safety Check on iPhone',

  // Summary
  'summary.critical.one': 'We found an app that matches a published list of stalkerware.',
  'summary.critical.other': 'We found {count} apps that match a published list of stalkerware.',
  'summary.high': 'We found serious warning signs. They are not proof, but they need a closer look.',
  'summary.medium': 'We found some warning signs worth checking.',
  'summary.low': 'We found a few minor things to check.',
  'summary.none': 'We did not find warning signs in the checks we could run.',
  'summary.incomplete':
    'We could not read the list of apps or their details from this phone, so this is not a clean result: most checks did not run. See "Information we could not read" below, then try the check again (unlock the phone and keep it connected).',
  'summary.notProof': 'This is not proof either way. No tool can show that a phone is free of monitoring.',
  'summary.counts': 'Apps to look at: {apps}. Phone settings to look at: {settings}. Checks we could not fully run: {notChecked}.',
  'summary.integrityModified': 'Warning: some snapshot files changed after they were collected, so this report may not match the phone.',
  'summary.aborted': 'The phone disconnected before the check finished, so some checks are missing.',

  // Not checked
  'notChecked.missing': '{rule}: could not check (missing: {sources}).',
  'notChecked.partial': '{rule}: only partly checked; some information was cut off or unclear.',
  'notChecked.notRequested': '{rule}: not checked. Run the scan with --deep to include it.',
  'notChecked.error': '{rule}: could not check because of an error.',
  'notChecked.manual.userCaCerts':
    'You can check certificates yourself: Settings > Security > Encryption & credentials > Trusted credentials > User. On most personal phones this list is empty.',
  'notChecked.sourcesHeading': 'Information we could not read: {sources}.',

  'source.deviceTime': 'phone clock',
  'source.getprop': 'phone and Android version details',
  'source.packages': 'list of installed apps',
  'source.dumpsysPackage': 'app details (permissions, install source)',
  'source.launcher': 'app icons',
  'source.devicePolicy': 'device admin apps',
  'source.roles': 'default apps (texts, calls, assistant)',
  'source.deviceIdle': 'battery exemptions',
  'source.appops': 'special app permissions',
  'source.settings': 'security settings',
  'source.userCaCerts': 'user-installed certificates',
  'source.network': 'network connections (VPN)',
  'source.vpn': 'VPN app',
  'source.services': 'system services',
  'source.su': 'root check',
  'source.apkHashes': 'app file fingerprints (--deep)',
  'source.apkCerts': 'who signed each app file (--deep)',
  'source.users': 'users and profiles on the phone',

  // After the check
  'after.debugging':
    'If you turned on USB debugging for this check, you can turn it off in Settings > System > Developer options, and tap "Revoke USB debugging authorizations". If someone checks your phone, think first about whether they could notice settings being turned on or off.',
  'after.limits':
    'A check like this cannot prove that nothing on a phone is watching. If you still think someone is watching, a trained professional such as a tech-safety advocate may be needed to know for sure. If you later reset this phone or set up a new one, restoring apps from a backup can bring a monitoring app back; install your apps again from the app store instead.',
  'after.keep': 'Keep this report and any snapshot in a safe place. They show what the phone looked like at the time of the check.',
  'after.share':
    'You can share the snapshot folder with an advocate or expert. It holds technical information about the phone and its apps, but no messages, photos, contacts or call history.',

  // About
  'about.iocs': 'Stalkerware list: Echap stalkerware-indicators, {apps} apps and {packages} package names, version {commit} ({date}). Licensed CC BY 4.0: {license}.',
  'about.iocsOrigin.pinned': 'This is the copy that came with the tool.',
  'about.iocsOrigin.updated': 'Downloaded with update-iocs: {path}. The apps of the copy that came with the tool are kept as well.',
  'about.iocsOrigin.explicit': 'Loaded from: {path}',
  'about.iocsOld': 'The stalkerware list is {days} days old. On a safe computer, run "safetycatch-phone update-iocs" to get the newest list.',
  'about.attribution': 'Indicator data by Echap (https://echap.eu.org/) and contributors: {repo}',
  'about.integrity.consistent':
    'Snapshot check: every file matches the fingerprint in the manifest stored with it. This cannot show that a file and the manifest were not changed together: compare the manifest fingerprint below with the one shown when the snapshot was made.',
  'about.manifestHash': 'Manifest fingerprint (SHA-256): {hash}',
  'about.integrity.modified': 'Snapshot check: some files changed after collection: {problems}',
  'about.integrity.no-manifest': 'Snapshot check: this snapshot has no manifest, so we cannot confirm the files were not changed.',
  'about.integrity.live': 'Data was read directly from the phone during this check.',
  'about.clock': 'Ages and dates use the phone’s clock ({time}).',
  'about.clockFallback': 'The phone’s clock was not available, so ages use the {source} time.',
  'about.deep': 'Deep check (--deep): {state}.',
  'about.deep.on': 'app files were compared with known stalkerware samples, and the certificates that signed them with those of known stalkerware makers',
  'about.deep.off': 'not used',

  // Limitations
  'limits.list': 'This check only knows the stalkerware on Echap’s public list and the warning signs described in this report. New or custom monitoring tools can be missed.',
  'limits.root': 'Without root access, adb cannot look inside other apps, their files or their network traffic.',
  'limits.users': 'It checks the phone’s main user. Other users and work profiles are listed, and apps on the stalkerware list are found in every profile, but what an app may do there is not checked. A locked or stopped profile cannot be read at all.',
  'limits.names': 'Apps are shown by their package name (for example com.example.app), which can be different from the name you see on the screen.',
  'limits.accounts': 'Someone can also monitor you through shared accounts, cloud backups or a second device. A clean result here does not rule that out. The checklist "Accounts, linked devices and trackers" shows how to look at those yourself.',

  // Accounts, linked devices and trackers (things adb cannot see). Steps for Google and Apple were
  // checked against the linked help pages on 2026-12-10; see docs/links.md.
  'checklist.heading': 'Accounts, linked devices and trackers: check these yourself',
  'checklist.intro':
    'Someone can watch you without any app on this phone: through a messaging account linked to their computer, a shared Google or Apple account, location sharing or a hidden tracker. This tool cannot see those, but you can check them in a few minutes. Works for Android and iPhone.',
  'checklist.caution':
    'Before you remove or log out anything: take a screenshot of what you see, and think about your safety. Logging out a device or stopping location sharing can be noticed by the other person. It is fine to only look for now.',
  'checklist.messaging.title': 'Messaging apps linked to another phone or computer',
  'checklist.messaging.steps':
    'WhatsApp, Signal and Telegram can each be used on other devices at the same time as your phone. Anyone with a linked device can read new messages. In WhatsApp and Signal, open Settings (or the menu) and look for "Linked devices"; in Telegram, open Settings and look for "Devices". Look for any computer, browser or tablet you do not recognise, and the time it was last active.',
  'checklist.google.title': 'Devices signed in to your Google account',
  'checklist.google.steps':
    'Go to your Google Account, tap Security & sign-in, and on the Your devices panel select Manage all devices. A phone, computer or browser you do not recognise can see your email, photos, backups and location history. Tapping a device and then Sign out removes it.',
  'checklist.location.title': 'Who can see your location',
  'checklist.location.steps':
    'Go to myaccount.google.com, choose People & sharing, then Location Sharing, then Manage Location Sharing, and look at the list of people. Location can also be shared through Find Hub, Google Maps, Messages, Family Link and Personal Safety, so check those apps too.',
  'checklist.findhub.title': 'Tags and devices shared through Find Hub',
  'checklist.findhub.steps':
    'In Google’s Find Hub app, the owner of a tracker tag or device can share it with up to 10 other people, who can then see where it is. Open Find Hub, select each device or tag in turn and tap Settings: the people it is shared with are shown there (next to a person, More and then Stop sharing ends it). A tag’s location can also be given out as a web link that works for up to 7 days: on the tag’s page, look at Share item location. If a tag you carry belongs to someone else’s account, they can see where it is; the tracker scan below finds such tags.',
  'checklist.trackers.title': 'A hidden tracker (such as a tag in a bag or car)',
  'checklist.trackers.steps':
    'On Android 6 and up: open Settings, tap Safety & emergency, then Unknown tracker alerts, then Scan now. The scan takes about 10 seconds; keep the phone near your things. The same screen lists past tracker alerts (they are deleted after 48 hours).',
  'checklist.iphone.title': 'If you also use an iPhone',
  'checklist.iphone.steps':
    'On iOS 16 or later, go to Settings > Privacy & Security > Safety Check. "Manage Sharing & Access" lets you review which people and apps you share with and which devices are connected to your Apple Account, one by one. "Emergency Reset" stops all sharing at once, which the other person may notice.',
  'checklist.passwords.title': 'Shared or guessed passwords',
  'checklist.passwords.steps':
    'If someone knows your Google, Apple or messaging password, or the PIN of this phone, they can see a lot from their own device. Changing the password and turning on 2-step verification signs them out, and they may notice. A support organisation can help you plan when to do this.',

  // Install sources (for app headings)
  'install.system': 'part of the phone’s built-in software',
  'install.play': 'Google Play Store',
  'install.oem-store': '{name}',
  'install.other-store': '{name} (an app store outside Google Play)',
  'install.package-installer': 'an app file opened on the phone',
  'install.adb': 'a computer, over USB',
  'install.other-app': 'another app ({name})',
  'install.unknown': 'unknown (no installer recorded)',

  // Evidence lines
  'evidence.indicator': 'Listed by Echap as: {name} ({type})',
  'evidence.indicatorAliases': 'Also sold as: {aliases}',
  'evidence.sample': 'App file matches an Echap sample of: {name}',
  'evidence.apkHash': 'App file SHA-256: {hash}',
  'evidence.certificateMatch': 'Signed with a certificate that Echap lists for: {name} ({type})',
  'evidence.certificate': 'Signing certificate SHA-1: {hashes}',
  'evidence.otherProfiles': 'Installed in user or profile number: {ids}',
  'evidence.keyHistory': 'Earlier signing keys named by the phone: {n} (as short codes, which cannot be compared with the list)',
  'evidence.user': 'User or profile {id} ({kind}): {state}',
  'userKind.work': 'work profile',
  'userKind.profile': 'profile, for example a Private Space or app copies',
  'userKind.guest': 'guest',
  'userKind.user': 'another user',
  'userState.running': 'running',
  'userState.paused': 'paused or locked',
  'userState.stopped': 'locked or stopped: its settings could not be read',
  'evidence.profile': 'User or profile {id}: {apps} apps installed; {onlyThere} of them only there, {nonStore} of those from outside an app store',
  'evidence.installer': 'Installed from: {source}',
  'evidence.installerStartedBy': 'Install started by: {pkg}',
  'evidence.installTime': 'First installed: {time} (phone time, about {days} days before the check)',
  'evidence.version': 'App version: {version}',
  'evidence.accessibility': 'Accessibility service: {component}',
  'evidence.notificationListener': 'Notification access: {component}',
  'evidence.deviceAdmin': 'Device admin: {component}',
  'evidence.role': 'Default app for: {role}',
  'evidence.keyboard': 'Default keyboard: {component}',
  'evidence.permissions': 'Granted access to: {list}',
  'evidence.hce': 'Contactless card service: {component}',
  'evidence.capabilities': 'Powers found: {list}',
  'evidence.playProtect': 'Settings read: {values}',
  'evidence.userCa': 'Certificate files: {files}',
  'evidence.proxy': 'Proxy: {proxy}',
  'evidence.privateDns': 'Private DNS server: {host}',
  'evidence.vpnInterfaces': 'VPN network interfaces: {list}',
  'evidence.vpnApp': 'VPN app: {pkg}',
  'evidence.alwaysOnVpn': 'Always-on VPN app: {pkg} (block connections without VPN: {lockdown})',
  'evidence.patch': 'Security update: {patch} (about {days} days old)',
  'evidence.android': 'Android {version} (SDK {sdk})',
  'evidence.su': 'su program found at: {paths}',
  'evidence.rootApps': 'Root manager app installed: {apps}',
  'evidence.boot': 'Signals: {signals}',
  'evidence.intrusionLogging': 'An intrusion logging service is present on this phone.',
  'evidence.yes': 'yes',
  'evidence.no': 'no',

  'role.sms': 'text messages (SMS)',
  'role.dialer': 'phone calls',
  'role.assistant': 'digital assistant',

  'cap.accessibility': 'reads the screen (Accessibility)',
  'cap.notificationListener': 'reads notifications',
  'cap.deviceAdmin': 'device admin',
  'cap.overlay': 'draws over other apps',
  'cap.smsAccess': 'reads text messages',
  'cap.callLogAccess': 'reads call history',
  'cap.backgroundLocation': 'location in the background',
  'cap.camera': 'camera',
  'cap.microphone': 'microphone',
  'cap.requestsInstallPackages': 'can ask to install apps',
  'cap.usageAccess': 'sees which apps you use',
  'cap.allFilesAccess': 'reads all files',

  'indicatorType.stalkerware': 'stalkerware',
  'indicatorType.watchware': 'monitoring app ("watchware")',

  // ---------------------------------------------------------------- rules
  'rule.ioc.stalkerware-package.title': 'App on a published stalkerware list',
  'rule.ioc.stalkerware-package.what': 'This app’s package name is on Echap’s public list of stalkerware. Stalkerware is software that lets another person secretly watch a phone.',
  'rule.ioc.stalkerware-package.why': 'Apps on this list can often read messages, track location, record calls or turn on the microphone, and send all of it to someone else.',
  'rule.ioc.stalkerware-package.next':
    'Do not remove it yet. Removing it can alert the person who installed it and may not be safe. Keep this report as evidence, make a safety plan with an advocate, and use a different, trusted device to look for help.',

  'rule.ioc.stalkerware-package-system.title': 'Built-in app with a name on the stalkerware list',
  'rule.ioc.stalkerware-package-system.what': 'This app is part of the phone’s built-in software, but its package name is on Echap’s stalkerware list.',
  'rule.ioc.stalkerware-package-system.why':
    'Stalkerware is rarely built in, so this could be a name clash. It could also mean someone with full control of the phone (root) hid an app inside the system.',
  'rule.ioc.stalkerware-package-system.next': 'Ask an expert to look at this report before you change anything. Keep this report as evidence.',

  'rule.ioc.watchware-package.title': 'Monitoring app on a published list',
  'rule.ioc.watchware-package.what':
    'This app is on Echap’s list of "watchware": monitoring apps that do not try to hide, such as some child-tracking or family-locator apps.',
  'rule.ioc.watchware-package.why': 'These apps can share your location, messages or activity with another person. That is only fine if you chose it and agreed to it.',
  'rule.ioc.watchware-package.next':
    'If you did not install this app or agree to it, treat it as a warning sign. Think about your safety before removing it, because the other person may notice.',

  'rule.ioc.stalkerware-apk-hash.title': 'App file matches a known stalkerware sample',
  'rule.ioc.stalkerware-apk-hash.what': 'The app’s installation file has exactly the same fingerprint (SHA-256) as a sample in Echap’s stalkerware collection.',
  'rule.ioc.stalkerware-apk-hash.why': 'An exact match means this is the same file that researchers identified as stalkerware.',
  'rule.ioc.stalkerware-apk-hash.next':
    'Do not remove it yet. Removing it can alert the person who installed it and may not be safe. Keep this report as evidence and talk to an advocate about a safety plan.',

  'rule.ioc.stalkerware-cert.title': 'App signed by a known stalkerware maker',
  'rule.ioc.stalkerware-cert.what':
    'The app’s installation file is signed with a certificate that is on Echap’s public stalkerware list. A signing certificate is the maker’s seal on an app.',
  'rule.ioc.stalkerware-cert.why':
    'Sellers of stalkerware often change an app’s name and icon so it is not recognised, but they keep signing it with the same certificate. This match holds even when the name is not on the list.',
  'rule.ioc.stalkerware-cert.next':
    'Do not remove it yet. Removing it can alert the person who installed it and may not be safe. Keep this report as evidence and talk to an advocate about a safety plan.',

  'rule.ioc.watchware-cert.title': 'App signed by the maker of a listed monitoring app',
  'rule.ioc.watchware-cert.what':
    'The app’s installation file is signed with a certificate that Echap lists for "watchware": monitoring apps that do not try to hide, such as some child-tracking or family-locator apps. The app’s own name is not on the list.',
  'rule.ioc.watchware-cert.why':
    'The same company may make other, harmless apps and sign them with the same certificate, so this is a reason to look at the app, not proof of monitoring.',
  'rule.ioc.watchware-cert.next':
    'Check what this app is and what powers it has (see its other findings). If you did not install it or agree to it, treat it as a warning sign and think about your safety before removing it.',

  'rule.app.monitoring-combo.title': 'App from outside an app store with many powers to watch the phone',
  'rule.app.monitoring-combo.what':
    'This app was not installed from an app store and has a mix of strong powers, such as reading the screen or notifications, using the microphone or camera, reading texts or tracking location.',
  'rule.app.monitoring-combo.why': 'Monitoring apps need exactly this kind of mix. Some genuine apps also need several of these powers, so this is a warning sign, not proof.',
  'rule.app.monitoring-combo.next':
    'Check whether you recognise this app and remember installing it. If not, talk to an advocate before removing it, and keep this report.',

  'rule.app.monitoring-combo-store.title': 'App with many powers to watch the phone',
  'rule.app.monitoring-combo-store.what':
    'This app came from an app store and has a mix of strong powers, such as reading the screen or notifications, using the microphone or camera, reading texts or tracking location.',
  'rule.app.monitoring-combo-store.why':
    'App stores check apps, but some monitoring apps (for example family trackers) are still sold there. Someone with access to your phone could have installed one.',
  'rule.app.monitoring-combo-store.next':
    'Check whether you know this app and why it has these powers. If you did not choose it, treat it as a warning sign and think about safety before changing anything.',

  'rule.app.accessibility-nonstore.title': 'App from outside an app store can read the screen',
  'rule.app.accessibility-nonstore.what': 'This app has Accessibility access and was not installed from an app store.',
  'rule.app.accessibility-nonstore.why':
    'Accessibility access lets an app see what is on the screen and tap buttons for you. Tools for people with disabilities need it, but it can also be used to read messages and passwords.',
  'rule.app.accessibility-nonstore.next':
    'If you do not use this app as an accessibility tool, treat it as a warning sign. You can see it in Settings > Accessibility. Think about safety before turning it off.',

  'rule.app.accessibility-store.title': 'App can read the screen (Accessibility access)',
  'rule.app.accessibility-store.what': 'This app has Accessibility access. It was installed from an app store.',
  'rule.app.accessibility-store.why':
    'Screen readers, password managers and some launchers use Accessibility access for good reasons. It can also be misused to read what is on the screen.',
  'rule.app.accessibility-store.next': 'Check that you know this app and want it to have this access. You can see it in Settings > Accessibility.',

  'rule.app.notification-listener-nonstore.title': 'App from outside an app store can read your notifications',
  'rule.app.notification-listener-nonstore.what': 'This app can read all notifications and was not installed from an app store.',
  'rule.app.notification-listener-nonstore.why': 'Notifications often show the start of messages, codes and emails. A monitoring app can copy them and send them to someone else.',
  'rule.app.notification-listener-nonstore.next':
    'If you do not recognise this app, treat it as a warning sign. It is listed under Settings > Notifications > Notification access (the name differs by phone).',

  'rule.app.notification-listener-store.title': 'App can read your notifications',
  'rule.app.notification-listener-store.what': 'This app can read all notifications. It was installed from an app store.',
  'rule.app.notification-listener-store.why': 'Smartwatch apps and some launchers need this. It also lets an app see the start of your messages and codes.',
  'rule.app.notification-listener-store.next': 'Check that you know this app and want it to have this access.',

  'rule.app.restricted-setting-unlocked.title': 'Someone unlocked a blocked setting for an app installed from a file',
  'rule.app.restricted-setting-unlocked.what':
    'This app was installed from a file (a download, or a file on the phone), and it can read the screen or the notifications.',
  'rule.app.restricted-setting-unlocked.why':
    'Since Android 13 the phone refuses this access to an app installed from a file. It only works after someone opens the app’s page in Settings and chooses "Allow restricted settings", which needs the unlocked phone and is done on purpose. Some people do this themselves for a tool they trust.',
  'rule.app.restricted-setting-unlocked.next':
    'If you did not do this yourself, treat it as a strong warning sign. Talk to an advocate before changing anything, and keep this report.',

  'rule.app.strong-access-protect-off.title': 'App from outside an app store has strong access, and Play Protect is off',
  'rule.app.strong-access-protect-off.what':
    'This app did not come from an app store. It can read the screen or the notifications, or it is a device admin. At the same time the phone’s built-in app scanner (Google Play Protect) is turned off.',
  'rule.app.strong-access-protect-off.why':
    'Each of these can have an ordinary reason. Together they are a warning sign, not proof: instructions for installing monitoring apps often tell the installer to turn Play Protect off first, so that the phone does not warn about the app.',
  'rule.app.strong-access-protect-off.next':
    'If you did not set this up yourself, do not remove the app or turn Play Protect back on yet. The person who installed it may notice, and that can put you at risk. Talk to an advocate first, and keep this report.',

  'rule.app.device-admin-nonstore.title': 'App from outside an app store is a device admin',
  'rule.app.device-admin-nonstore.what': 'This app is a "device admin" and was not installed from an app store.',
  'rule.app.device-admin-nonstore.why':
    'Device admin apps can lock or wipe the phone, and they are harder to uninstall. Monitoring apps use this to stop people removing them.',
  'rule.app.device-admin-nonstore.next':
    'If you do not recognise this app, treat it as a warning sign. Device admin apps are listed in Settings > Security (look for "Device admin apps"). Think about safety before changing anything.',

  'rule.app.device-manager.title': 'This phone is managed by an app',
  'rule.app.device-manager.what': 'An app has management control over this phone or a profile on it (device owner or profile owner).',
  'rule.app.device-manager.why': 'Work and school phones are often managed like this. A managing app can see and control a lot, such as apps, settings and network traffic.',
  'rule.app.device-manager.next': 'If this is not a work or school phone, ask who set this up and why. An advocate or expert can help.',

  'rule.app.device-manager-nonstore.title': 'App from outside an app store controls this phone',
  'rule.app.device-manager-nonstore.what': 'An app that was not installed from an app store has management control over this phone or a profile on it.',
  'rule.app.device-manager-nonstore.why': 'Management control lets an app see and control apps, settings and network traffic. This is very unusual on a personal phone.',
  'rule.app.device-manager-nonstore.next': 'Talk to an advocate or expert before changing anything. Keep this report as evidence.',

  'rule.app.sms-role-nonstore.title': 'Text messages go to an app from outside an app store',
  'rule.app.sms-role-nonstore.what': 'The default app for text messages (SMS) was not installed from an app store.',
  'rule.app.sms-role-nonstore.why':
    'The default SMS app receives every text, including bank and login codes. Monitoring apps and banking-fraud apps try to become the default SMS app.',
  'rule.app.sms-role-nonstore.next':
    'If you did not choose this app for your texts, treat it as a serious warning sign. Talk to an advocate before changing it, and never share codes sent to you by text.',

  'rule.app.dialer-role-nonstore.title': 'Phone calls go through an app from outside an app store',
  'rule.app.dialer-role-nonstore.what': 'The default phone (dialer) app was not installed from an app store.',
  'rule.app.dialer-role-nonstore.why': 'The default phone app sees every call and could record or redirect calls.',
  'rule.app.dialer-role-nonstore.next': 'If you did not choose this app for calls, treat it as a warning sign.',

  'rule.app.assistant-role-nonstore.title': 'Digital assistant is an app from outside an app store',
  'rule.app.assistant-role-nonstore.what': 'The phone’s default digital assistant was not installed from an app store.',
  'rule.app.assistant-role-nonstore.why': 'An assistant can be allowed to see what is on the screen and to listen for voice commands.',
  'rule.app.assistant-role-nonstore.next': 'If you did not choose this assistant, treat it as a warning sign.',

  'rule.app.keyboard-nonstore.title': 'Keyboard from outside an app store',
  'rule.app.keyboard-nonstore.what': 'The keyboard you type with was not installed from an app store.',
  'rule.app.keyboard-nonstore.why': 'A keyboard sees everything you type, including passwords and messages. A fake keyboard can record it.',
  'rule.app.keyboard-nonstore.next':
    'If you did not choose this keyboard, treat it as a warning sign. Keyboards are set in Settings > System > Keyboard (the place differs by phone).',

  'rule.app.usage-access-nonstore.title': 'App from outside an app store can see which apps you use',
  'rule.app.usage-access-nonstore.what': 'This app has "Usage access" and was not installed from an app store.',
  'rule.app.usage-access-nonstore.why': 'Usage access shows which apps you open and for how long. Monitoring apps use it to report your activity.',
  'rule.app.usage-access-nonstore.next': 'Check that you know this app and why it needs usage access.',

  'rule.app.can-install-apps-nonstore.title': 'App from outside an app store can install other apps',
  'rule.app.can-install-apps-nonstore.what': 'This app was not installed from an app store and is allowed to install other apps.',
  'rule.app.can-install-apps-nonstore.why':
    'Harmful apps often arrive in two steps: a first app that then installs the real one. This permission makes that possible.',
  'rule.app.can-install-apps-nonstore.next':
    'If you do not know why this app needs to install apps, treat it as a warning sign. This is listed under "Install unknown apps" in Settings.',

  'rule.app.can-install-apps-store.title': 'App can install other apps',
  'rule.app.can-install-apps-store.what': 'This app is allowed to install other apps, for example from downloaded files.',
  'rule.app.can-install-apps-store.why':
    'Browsers and file managers get this permission when someone installs an app file with them. It makes installing apps from outside an app store easier.',
  'rule.app.can-install-apps-store.next': 'If you did not allow this, you can turn it off under "Install unknown apps" in Settings when it is safe to make changes.',

  'rule.app.sideloaded.title': 'App installed from outside an app store',
  'rule.app.sideloaded.what': 'This app was not installed from Google Play or the phone maker’s app store.',
  'rule.app.sideloaded.why':
    'Most people get apps from an app store. Stalkerware is usually installed from outside the store by someone who had the phone in their hands. Many safe apps are installed this way too.',
  'rule.app.sideloaded.next': 'Check whether you recognise this app and remember installing it.',

  'rule.app.dump-altered.title': 'App’s entry in the phone’s app list looks altered',
  'rule.app.dump-altered.what':
    'The phone’s list of installed apps shows extra lines for this app that Android never writes twice, or it calls the app built in while everything else says it was installed later.',
  'rule.app.dump-altered.why':
    'An app can put line breaks into its own version name and so add lines to that list, for example to look like a part of Android and avoid checks like this one. Honest apps have no reason to do this. This check treats the app as an ordinary installed app.',
  'rule.app.dump-altered.next':
    'Treat this as a strong warning sign. Do not remove the app yet: the person who installed it may notice. Talk to an advocate first, and keep this report.',

  'rule.app.key-rotated.title': 'App’s signing key was changed; its earlier keys were not compared',
  'rule.app.key-rotated.what': 'This app, from outside an app store, has been signed with more than one key over time. Android keeps the history. Honest apps sometimes change their key too.',
  'rule.app.key-rotated.why': 'Known stalkerware is also recognised by its signing key. The phone’s app list shows the earlier keys only as short codes, so this check could not compare them with the list.',
  'rule.app.key-rotated.next': 'Run the check again with --deep: it reads the earlier keys from the app file itself and compares them with the list.',

  'rule.app.installed-by-adb.title': 'App installed from a computer',
  'rule.app.installed-by-adb.what': 'This app was installed from a computer over a USB cable (with USB debugging).',
  'rule.app.installed-by-adb.why': 'This needs the phone to be unlocked and plugged into a computer. If you never did this, someone else may have had the phone.',
  'rule.app.installed-by-adb.next': 'If you did not install this app this way, treat it as a warning sign and keep this report.',

  'rule.app.adb-strong-access.title': 'App installed from a computer has strong access to the phone',
  'rule.app.adb-strong-access.what':
    'This app was installed from a computer over a cable, and it can read the screen, read notifications or act as a device admin.',
  'rule.app.adb-strong-access.why':
    'Installing this way needs the unlocked phone in someone’s hands and skips the checks that app stores and the phone’s own installer make. Together with this much access, it is how monitoring apps are often put on a phone. Developers and some repair shops also install apps this way.',
  'rule.app.adb-strong-access.next':
    'If you did not install this app from a computer yourself, treat it as a strong warning sign. Talk to an advocate before changing anything, and keep this report.',

  'rule.app.other-profile-nonstore.title': 'App from outside an app store in another profile on this phone',
  'rule.app.other-profile-nonstore.what':
    'This app is not installed for the phone’s main user. It is installed only in another user or profile on the phone, such as a work profile, a Private Space or a second user, and it did not come from an app store.',
  'rule.app.other-profile-nonstore.why':
    'An app in another profile does not show among your normal apps. This check reads what apps may do for the main user only, so what this app is allowed to do in its profile was not checked.',
  'rule.app.other-profile-nonstore.next':
    'If the profile is yours (for example a work profile or your own Private Space), open it and look at the app. If you did not know the phone had another profile, treat that as a warning sign and ask an advocate or expert for help.',

  'rule.app.hidden-icon-nonstore.title': 'App from outside an app store has no icon',
  'rule.app.hidden-icon-nonstore.what': 'This app was not installed from an app store and does not show an icon in the app list.',
  'rule.app.hidden-icon-nonstore.why': 'Monitoring apps often hide their icon so the person being watched does not notice them. Some helper apps also have no icon.',
  'rule.app.hidden-icon-nonstore.next':
    'Look for this app in Settings > Apps (you may need to choose "Show system apps"). If you do not recognise it, treat it as a warning sign.',

  'rule.app.secret-code-nonstore.title': 'Hidden app that opens when a secret code is dialled',
  'rule.app.secret-code-nonstore.what': 'This app was not installed from an app store, has no icon, and is set up to open when a secret code is typed into the phone app.',
  'rule.app.secret-code-nonstore.why':
    'Some stalkerware hides its icon and can only be opened by dialling a code such as *#*#543210#*#*, so the person who installed it can get back in while the owner of the phone never sees it. Ordinary apps from outside an app store rarely do this.',
  'rule.app.secret-code-nonstore.next':
    'Do not dial codes to test it. Keep this report, and read the safety advice before removing the app: removing it can alert the person who installed it.',

  'rule.app.recent-nonstore.title': 'Recently installed from outside an app store',
  'rule.app.recent-nonstore.what': 'This app was installed from outside an app store within the last {days} days.',
  'rule.app.recent-nonstore.why': 'If the phone was out of your sight around that time, the timing may matter.',
  'rule.app.recent-nonstore.next': 'Think about whether you installed it. The install date is in the details.',

  'rule.app.battery-exempt-nonstore.title': 'App from outside an app store can run in the background all the time',
  'rule.app.battery-exempt-nonstore.what': 'This app is excluded from battery saving and was not installed from an app store.',
  'rule.app.battery-exempt-nonstore.why': 'Monitoring apps ask for this so the phone never pauses them. Many normal apps ask for it too.',
  'rule.app.battery-exempt-nonstore.next': 'Check that you know this app.',

  'rule.fraud.overlay-accessibility-sms.title': 'Warning signs seen in banking-fraud apps',
  'rule.fraud.overlay-accessibility-sms.what': 'This app is from outside an app store and can read the screen, draw over other apps and read your text messages.',
  'rule.fraud.overlay-accessibility-sms.why':
    'Apps that steal from bank accounts often use exactly this mix: a fake screen over your banking app, reading what you type, and catching the codes your bank texts you.',
  'rule.fraud.overlay-accessibility-sms.next':
    'Do not use banking apps on this phone until this is checked. If you are worried, contact your bank from a different device. If someone else may have installed the app, think about safety before removing it.',

  'rule.fraud.nfc-card-emulation-nonstore.title': 'App from outside an app store can act as a payment card',
  'rule.fraud.nfc-card-emulation-nonstore.what': 'This app was not installed from an app store and can make the phone act like a contactless (NFC) card.',
  'rule.fraud.nfc-card-emulation-nonstore.why':
    'Payment apps use this, but scams use it to pass someone’s card details to another phone and take money at a cash machine or shop.',
  'rule.fraud.nfc-card-emulation-nonstore.next':
    'Do not tap your bank card against your phone for any app. If you used this app with your card, contact your bank from a different device.',

  'rule.fraud.nfc-access-nonstore.title': 'App from outside an app store can read contactless cards',
  'rule.fraud.nfc-access-nonstore.what': 'This app was not installed from an app store and can use the phone’s contactless (NFC) reader.',
  'rule.fraud.nfc-access-nonstore.why': 'Card-stealing scams ask people to hold their bank card against the phone so the app can copy it.',
  'rule.fraud.nfc-access-nonstore.next': 'Never hold your bank card against your phone because an app asks you to. If you did, contact your bank from a different device.',

  'rule.device.play-protect-off.title': 'Google Play Protect is turned off',
  'rule.device.play-protect-off.what': 'The phone’s built-in app scanner (Google Play Protect) is turned off.',
  'rule.device.play-protect-off.why': 'Play Protect warns about many harmful apps. Instructions for installing stalkerware often tell the installer to turn it off first.',
  'rule.device.play-protect-off.next':
    'If you did not turn it off, someone else may have. When it is safe to make changes, turn it on in the Play Store app: profile icon > Play Protect > Settings.',

  'rule.device.adb-install-verification-off.title': 'Apps installed from a computer are not checked',
  'rule.device.adb-install-verification-off.what': 'The setting that checks apps installed over USB is turned off.',
  'rule.device.adb-install-verification-off.why': 'This makes it easier to install a harmful app from a computer without any warning.',
  'rule.device.adb-install-verification-off.next': 'If you did not change this, someone else may have. It is in Developer options ("Verify apps over USB").',

  'rule.device.unknown-sources-legacy.title': 'Phone allows apps from unknown sources',
  'rule.device.unknown-sources-legacy.what': 'On this older Android version, installing apps from outside an app store is allowed for the whole phone.',
  'rule.device.unknown-sources-legacy.why': 'This makes it easier for someone to install a monitoring app.',
  'rule.device.unknown-sources-legacy.next': 'If you did not turn this on, someone else may have. It is in Settings > Security > Unknown sources.',

  'rule.device.wireless-debugging-on.title': 'Wireless debugging is on',
  'rule.device.wireless-debugging-on.what': 'The phone accepts debugging connections over Wi-Fi.',
  'rule.device.wireless-debugging-on.why': 'A computer that was paired before can control the phone over Wi-Fi, without a cable.',
  'rule.device.wireless-debugging-on.next':
    'If you did not turn this on, someone else may have, and a computer they paired may be able to reach the phone. Turning it off or removing paired computers can be noticed by that person: talk to an advocate first, and keep this report. When it is safe, Developer options > Wireless debugging lets you turn it off and remove paired computers.',

  'rule.device.user-ca-certs.title': 'Extra security certificates are installed',
  'rule.device.user-ca-certs.what': 'Someone added one or more security certificates to this phone (the "User" certificates).',
  'rule.device.user-ca-certs.why':
    'These certificates can let a person or company read internet traffic that would normally be protected. Workplaces and some apps use them for legitimate reasons.',
  'rule.device.user-ca-certs.next':
    'If you did not add them and this is not a work phone, treat it as a warning sign. They are in Settings > Security > Encryption & credentials > Trusted credentials > User.',

  'rule.device.user-ca-plus-vpn.title': 'Traffic could be read: extra certificate and VPN',
  'rule.device.user-ca-plus-vpn.what': 'The phone has extra security certificates installed and sends its traffic through a VPN.',
  'rule.device.user-ca-plus-vpn.why': 'Together these can let someone read much of what the phone sends and receives, including some passwords and messages.',
  'rule.device.user-ca-plus-vpn.next':
    'If you did not set these up and this is not a work phone, treat it as a serious warning sign. Talk to an advocate or expert before changing anything.',

  'rule.device.global-proxy.title': 'Internet traffic goes through a proxy',
  'rule.device.global-proxy.what': 'The phone is set to send web traffic through a proxy server.',
  'rule.device.global-proxy.why': 'A proxy can see and change web traffic. This setting is rarely used on personal phones.',
  'rule.device.global-proxy.next': 'If you did not set this up and this is not a work phone, treat it as a warning sign.',

  'rule.device.always-on-vpn-nonstore.title': 'All traffic is forced through a VPN app from outside an app store',
  'rule.device.always-on-vpn-nonstore.what': 'An always-on VPN is set, using an app that was not installed from an app store.',
  'rule.device.always-on-vpn-nonstore.why':
    'A VPN app can see where the phone connects and, together with other tools, read traffic. "Always on" keeps it running all the time.',
  'rule.device.always-on-vpn-nonstore.next': 'If you did not set this up, treat it as a warning sign. It is in Settings > Network > VPN.',

  'rule.device.always-on-vpn-store.title': 'An always-on VPN is set',
  'rule.device.always-on-vpn-store.what': 'The phone sends all traffic through a VPN app from an app store, all the time.',
  'rule.device.always-on-vpn-store.why': 'Many people use VPNs for privacy. A VPN app can also see which services the phone connects to.',
  'rule.device.always-on-vpn-store.next': 'Check that you chose this VPN.',

  'rule.device.vpn-active.title': 'A VPN is connected',
  'rule.device.vpn-active.what': 'A VPN connection was active during the check.',
  'rule.device.vpn-active.why': 'A VPN app can see which services the phone connects to. Many people use one for privacy.',
  'rule.device.vpn-active.next': 'Check that you know which VPN app is running and that you chose it.',

  'rule.device.private-dns-custom.title': 'Custom Private DNS server',
  'rule.device.private-dns-custom.what': 'The phone uses a custom "Private DNS" server.',
  'rule.device.private-dns-custom.why': 'The DNS server sees the names of the websites and services the phone uses. Some DNS services let the account owner see that list.',
  'rule.device.private-dns-custom.next':
    'If you did not set this up, someone else may be able to see which sites you visit. It is in Settings > Network > Private DNS.',

  'rule.device.patch-old.title': 'Security updates are a few months old',
  'rule.device.patch-old.what': 'The phone’s last security update is more than 3 months old.',
  'rule.device.patch-old.why': 'Updates fix security holes that harmful apps can use.',
  'rule.device.patch-old.next': 'When it is safe to do so, check for updates in Settings > System > Software update.',

  'rule.device.patch-very-old.title': 'Security updates are more than a year old',
  'rule.device.patch-very-old.what': 'The phone’s last security update is more than a year old.',
  'rule.device.patch-very-old.why': 'Old phones miss fixes for security holes that harmful apps can use.',
  'rule.device.patch-very-old.next': 'Check for updates. If none are offered, consider using a newer phone for private things when you can.',

  'rule.device.android-unsupported.title': 'Old Android version',
  'rule.device.android-unsupported.what': 'This phone runs Android 12 or older, which no longer gets security updates from Google.',
  'rule.device.android-unsupported.why': 'Security holes found after support ended are not fixed.',
  'rule.device.android-unsupported.next': 'If you can, use a newer phone for private messages and accounts.',

  'rule.device.root-signs.title': 'Signs the phone is rooted',
  'rule.device.root-signs.what': 'We found signs that apps can get full control of this phone (it is "rooted").',
  'rule.device.root-signs.why': 'Root lets monitoring apps hide deeply, read other apps’ data and survive normal removal.',
  'rule.device.root-signs.next': 'If you did not root this phone, talk to an expert. A factory reset may not be enough; an expert can advise.',

  'rule.device.extra-profile-present.title': 'This phone has more than one user or profile',
  'rule.device.extra-profile-present.what':
    'Besides the main user, the phone has at least one other user or profile. It may be yours: a work profile, a Private Space (Android 15 and later), a "dual apps" or "secure folder" copy, or a second user.',
  'rule.device.extra-profile-present.why':
    'Apps in another profile are kept apart from your normal apps and can be hidden behind their own lock. Names on the stalkerware list are matched in every profile, but the checks of what an app may do (read the screen, notifications and so on) look at the main user only.',
  'rule.device.extra-profile-present.next':
    'If you know the profile, nothing needs doing. If you do not, look in Settings for "Users", "Private space", "Work profile" or "Dual apps", and ask an advocate or expert before changing anything.',

  'rule.device.bootloader-unlocked.title': 'The phone’s system software can be replaced',
  'rule.device.bootloader-unlocked.what': 'The phone’s bootloader is unlocked, so its system software can be changed.',
  'rule.device.bootloader-unlocked.why': 'Someone with the phone could install changed system software that is hard to detect.',
  'rule.device.bootloader-unlocked.next': 'If you did not unlock it, ask an expert to look at the phone.',

  'rule.device.advanced-protection-off.title': 'Advanced Protection is available but off',
  'rule.device.advanced-protection-off.what': 'This phone supports Android’s Advanced Protection, and it is turned off.',
  'rule.device.advanced-protection-off.why':
    'Advanced Protection blocks apps from outside the store and turns on extra protections. Its "intrusion logging" can keep evidence for experts.',
  'rule.device.advanced-protection-off.next':
    'Once you have a safety plan, consider turning it on (Settings > Security & privacy > Advanced Protection). Turning it on changes settings, which someone watching the phone might notice.',

  'rule.device.play-protect-on.title': 'Google Play Protect is on',
  'rule.device.play-protect-on.what': 'The phone’s built-in app scanner is turned on.',
  'rule.device.play-protect-on.why': 'It checks apps for many known threats.',
  'rule.device.play-protect-on.next': 'Keep it on.',

  'rule.device.patch-recent.title': 'Recent security update',
  'rule.device.patch-recent.what': 'The phone had a security update in the last 3 months.',
  'rule.device.patch-recent.why': 'Recent updates fix known security holes.',
  'rule.device.patch-recent.next': 'Keep installing updates.',

  'rule.device.advanced-protection-on.title': 'Advanced Protection is on',
  'rule.device.advanced-protection-on.what': 'Android’s Advanced Protection is turned on.',
  'rule.device.advanced-protection-on.why': 'It blocks apps from outside the store and turns on extra protections.',
  'rule.device.advanced-protection-on.next':
    'Consider turning on "intrusion logging" (Advanced Protection > Expert features) so experts can check later if needed.',

  // ---------------------------------------------------------------- CLI
  'cli.help': `safetycatch-phone: a careful, read-only check of an Android phone for stalkerware and other warning signs.

Usage:
  safetycatch-phone doctor                 Check that adb is installed and the phone is connected
  safetycatch-phone collect [--out DIR]    Save a snapshot of the phone (read-only) to a folder
  safetycatch-phone scan                   Check the connected phone now
  safetycatch-phone scan --snapshot DIR    Check a saved snapshot (no phone needed)
  safetycatch-phone checklist              Check linked devices, location sharing and trackers
                                           yourself (Android or iPhone; no phone connection needed)
  safetycatch-phone update-iocs            Download the newest stalkerware list (uses the internet)

Options:
  --adb PATH        Path to adb (or to the platform-tools folder)
  --serial ID       Which phone to use when more than one is connected
  --deep            Also compare app files and their signing certificates with known stalkerware
  --json            Print the report as JSON
  --html FILE       Also save the report as an HTML file
  --iocs FILE       Use a specific stalkerware list file
  --recent-days N   How many days count as "recently installed" (default 30)
  --data-dir DIR    Where update-iocs stores the list
  --output FILE     update-iocs: write the list to this file instead
  --no-color        Plain text output
  --version         Show the version
  --help            Show this help

This tool never installs, removes or changes anything on the phone.
Safety first: removing a monitoring app can alert the person who installed it.
Read the safety advice in the README before you change anything.`,
  'cli.unknownCommand': 'Unknown command: {command}',
  'cli.usageHint': 'Run "safetycatch-phone help" to see how to use this tool.',
  'cli.optionNotFor': 'The option --{option} cannot be used with "{command}".',

  // Doctor
  'doctor.title': 'Checking your setup',
  'doctor.safety':
    'Before you start: if someone may be watching this phone, read the safety advice first. This tool only reads from the phone and never changes it.',
  'doctor.adbFound': 'Found adb: {path}',
  'doctor.adbVersion': 'adb version {version}',
  'doctor.adbMissing': `adb (Android Debug Bridge) was not found. It is a free tool from Google that lets this computer talk to the phone over a USB cable.
  1. Download "SDK Platform-Tools" for your computer from Google's official page:
     {url}
  2. Unzip it, for example into your Downloads folder.
  3. Run this again and say where adb is, for example:
       safetycatch-phone doctor --adb "C:\\Users\\YOU\\Downloads\\platform-tools\\adb.exe"   (Windows)
       safetycatch-phone doctor --adb ~/Downloads/platform-tools/adb                       (macOS, Linux)
     If you unzip it into Downloads, Desktop or your home folder, safetycatch-phone finds it by itself.
  You can also install it with a package manager (macOS: brew install --cask android-platform-tools; Debian/Ubuntu: sudo apt install adb).`,
  'doctor.adbRejectedScript': 'Please point --adb at the adb program itself (adb.exe on Windows), not a script.',
  'doctor.adbRejectedMissing': 'No adb program was found at: {path}',
  'doctor.adbBroken': 'adb was found but did not run correctly: {error}',
  'doctor.noDevice': `No phone found. On the phone:
  1. Open Settings > About phone and tap "Build number" 7 times until it says you are a developer.
     (Samsung: Settings > About phone > Software information > Build number.)
  2. Go to Settings > System > Developer options and turn on "USB debugging".
  3. Connect the phone with a USB cable that can carry data, and unlock the phone.
  4. When the phone asks "Allow USB debugging?", tap Allow.
  Google's instructions: {devOptions}
  Windows may need the phone maker's USB driver: {oemUsb}
  Note: turning on Developer options adds a new menu to Settings that someone checking the phone could notice. You can turn it off after the check.`,
  'doctor.unauthorized':
    'The phone is connected but has not allowed this computer yet. Unlock the phone and look for "Allow USB debugging?". Tap Allow. Only tick "Always allow from this computer" if this is your own, trusted computer.',
  'doctor.offline': 'The phone is connected but not responding. Unplug it, plug it back in, and unlock it.',
  'doctor.noPermissions': 'This computer is not allowed to use the phone over USB (common on Linux). See: {url}',
  'doctor.otherState': 'The phone is in "{state}" mode. Start the phone normally and unlock it.',
  'doctor.multiple': 'More than one phone is connected. Choose one with --serial ID: {list}',
  'doctor.serialNotFound': 'No connected phone has the serial {serial}. Connected: {list}',
  'doctor.ready': 'Ready: {model}, Android {version}.',
  'doctor.next': 'Next: run "safetycatch-phone collect" to save a snapshot, or "safetycatch-phone scan" to check the phone now.',

  // Collect
  'collect.start': 'Reading information from the phone. This tool only reads; it changes nothing on the phone. This can take a minute or two.',
  'collect.step.time': 'Reading the phone’s clock',
  'collect.step.getprop': 'Reading phone and Android version details',
  'collect.step.packages': 'Listing installed apps',
  'collect.step.dumpsysPackage': 'Reading app details (this is the slow part)',
  'collect.step.launcher': 'Checking which apps have icons',
  'collect.step.devicePolicy': 'Checking device admin apps',
  'collect.step.roles': 'Checking default apps',
  'collect.step.battery': 'Checking battery exemptions',
  'collect.step.appops': 'Checking special app permissions',
  'collect.step.certs': 'Checking security certificates',
  'collect.step.network': 'Checking VPN connections',
  'collect.step.services': 'Checking system services',
  'collect.step.root': 'Checking for root',
  'collect.step.users': 'Listing users and profiles',
  'collect.step.settings': 'Reading security settings',
  'collect.step.certificates': 'Reading who signed each app file (--deep)',
  'collect.step.hashes': 'Fingerprinting app files (--deep, can take a few minutes)',
  'collect.done': 'Snapshot saved to: {dir}',
  'collect.manifestHash':
    'Manifest fingerprint (SHA-256): {hash}\nWrite it down or take a photo of it, and keep it apart from the snapshot. When the snapshot is checked later, the report shows this fingerprint again only if manifest.json was not changed.',
  'collect.doneNote':
    'It holds technical information about the phone and its apps (no messages, photos, contacts or call history). Keep it somewhere safe. To make a report from it later, run: safetycatch-phone scan --snapshot "{dir}"',
  'collect.deviceLost': 'The phone disconnected before the check finished ({error}). What was read so far was kept.',
  'collect.badDir': 'Cannot use that folder: {error}',

  // Scan
  'scan.readingSnapshot': 'Reading snapshot: {dir}',
  'scan.live': 'Checking the connected phone. This tool only reads; it changes nothing on the phone.',
  'scan.htmlWritten': 'HTML report saved to: {file}',
  'scan.snapshotError': 'Could not read the snapshot: {error}',

  // Update
  'update.start':
    'Downloading the newest stalkerware list from Echap (github.com/AssoEchap/stalkerware-indicators). This is the only command that uses the internet; nothing about you or your phone is sent.',
  'update.done': 'Saved the stalkerware list: {apps} apps, {packages} package names, version {commit} ({date}).',
  'update.savedTo': 'Stored at: {file}',
  'update.fallback': 'Note: GitHub did not tell us the newest version id, so the files were taken from the "master" branch.',
  'update.failed': 'Could not update the stalkerware list: {error}. The list you already had is still used.',
  'update.attribution': 'Indicator data: Echap stalkerware-indicators, CC BY 4.0 ({url}).',

  // Errors
  'error.indicators': 'Could not load the stalkerware list: {error}',
  'error.indicatorWarning': 'Note: {warning}',
  'error.unexpected': 'Something went wrong: {error}',
  'error.badNumber': 'The option --{option} needs a whole number between {min} and {max}.',
  'error.htmlWrite': 'Could not save the HTML report: {error}',
} as const;

export type MessageKey = keyof typeof en;

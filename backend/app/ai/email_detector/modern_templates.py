"""Template-written modern emails used to supplement the public corpora when training.

Public phishing corpora are mostly old and contain few everyday transactional emails, so a model
trained on them alone treats every password reset or invoice as suspicious (or misses quiet,
link-free fraud). These templates are SYNTHETIC and are reported separately from real test data.
"""

from __future__ import annotations

import random

SLOTS: dict[str, list[str]] = {
    "name": ["Priya", "Daniel", "Aisha", "Rahul", "Sofia", "Chen", "Maria", "Tom", "Fatima", "Arjun", "Grace", "Lucas"],
    "boss": ["Mr. Menon", "Karen (CEO)", "the Managing Director", "Dr. Thomas", "David Lee, CFO", "the Principal"],
    "co": ["Northwind", "Bluepeak Logistics", "Greenfield Foods", "Apex Interiors", "Sunrise Textiles", "Orbit Labs"],
    "svc": ["Microsoft 365", "Google Workspace", "Netflix", "PayPal", "Amazon", "Dropbox", "DocuSign", "Apple ID", "Zoom", "LinkedIn", "your mailbox"],
    "bank": ["HDFC Bank", "State Bank", "Chase", "Barclays", "ICICI Bank", "Wells Fargo", "your bank"],
    "amt": ["$49.99", "Rs. 4,999", "$1,250.00", "EUR 860", "Rs. 18,400", "$312.40", "GBP 75.00"],
    "big": ["$18,750", "Rs. 6,40,000", "EUR 24,300", "$42,000", "GBP 9,800"],
    "day": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "tomorrow", "next week"],
    "time": ["9:30 am", "11am", "2:00 pm", "4 pm", "10:15", "noon"],
    "num": ["48213", "10927", "7751-A", "INV-2093", "88104", "#5561", "PO-3318"],
    "code": ["482913", "119204", "730556", "904412", "268871"],
    "hrs": ["24 hours", "12 hours", "48 hours", "2 hours", "today"],
    "doc": ["Q4 Salary Revision.pdf", "Updated Contract.docx", "Bonus List 2026.xlsx", "Invoice_7781.pdf", "Policy Update.pdf"],
    "proj": ["the website redesign", "the lab report", "the budget sheet", "the Q3 roadmap", "the onboarding guide", "the capstone project"],
    "carrier": ["DHL", "FedEx", "India Post", "Royal Mail", "UPS", "USPS"],
    "bye": ["Thanks", "Regards", "Best", "Kind regards", "Cheers", "Thank you"],
    "hi": ["Hi", "Hello", "Dear colleague", "Good morning", "Hey", "Dear customer", "Hi team"],
}

PHISHING: list[tuple[str, list[str]]] = [
    ("{svc}: action required", ["{hi}, we could not process your last payment and your {svc} subscription is on hold. Update your billing details at [link] within {hrs} to avoid losing access.", "{hi}, your {svc} membership will be cancelled because your card was declined. Re-enter your payment information here: [link]"]),
    ("Unusual sign-in detected", ["We blocked a sign-in to {svc} from a new device. If you do not confirm your identity at [link] within {hrs} your account will be locked.", "Someone has your password. Sign in at [link] now to keep your {svc} account and review the activity."]),
    ("{name} shared \"{doc}\" with you", ["{name} shared {doc} with you. This file is protected. Sign in with your work email and password to open it: [link]", "You have received a secure document, {doc}. Log in with your email account to view or download. [link] This link expires in {hrs}."]),
    ("Document ready for signature", ["{hi}, {doc} is waiting for your signature. Review document: [link]. You must verify your email password to access the file.", "All parties have completed {doc}. Authenticate with your email provider to view it at [link]."]),
    ("Quick request", ["{hi}, are you free right now? I'm stuck in a meeting and can't talk. I need you to pick up a few gift cards for a client and send me photos of the codes. I'll pay you back. {boss}", "Are you available? I need a favour handled discreetly. Buy five gift cards of {amt} each, scratch them and email me the numbers. Don't call, I'm in a conference. {boss}"]),
    ("Payment needed today", ["{name}, I need you to process a transfer of {big} to a new vendor before end of day. This is confidential, please don't discuss it with anyone until it's complete. I'll send the beneficiary details. {boss}", "Can you make an urgent wire of {big} today? Reply once it's done, I'm boarding a flight and will not be reachable. {boss}"]),
    ("Change of bank details", ["{hi}, please be informed that our bank account has changed due to an audit. Kindly remit payment for invoice {num} to the new account below and disregard the previous details. {co} Accounts", "Our account is currently under review so we cannot receive funds there. Please send all outstanding payments to our new beneficiary account. Confirm once the transfer of {big} is made. {bye}, {co}"]),
    ("Payroll update", ["Hi, I changed banks and need my salary deposited to a new account before the next payroll. Can you update it for me today? What information do you need? {bye}, {name}", "Please change my direct deposit information, my old account is closed. I'd like it to take effect this pay period. {name}"]),
    ("Your parcel is on hold", ["{carrier}: your package could not be delivered because of an unpaid fee of {amt}. Pay now to schedule redelivery: [link]", "Your shipment is held at customs. A small clearance charge is required within {hrs}. Confirm your address and card at [link]. {carrier}"]),
    ("KYC update pending", ["Dear customer, your {bank} account will be blocked today as your KYC is not updated. Click [link] and submit your card number and PIN to continue service.", "{bank}: your net banking access is suspended. Complete verification at [link] using your user ID, password and OTP."]),
    ("Refund approved", ["You are eligible for a tax refund of {amt}. Submit your bank details at [link] before {day} to receive it.", "We owe you a refund of {amt} from {svc}. To release the money, confirm your card details here [link]."]),
    ("Order confirmation {num}", ["Thank you for your purchase of {amt}. If you did not authorise this charge call our support line immediately at the number below to cancel and get a refund. Our agent will help you install the refund tool.", "Your antivirus plan has been renewed for {amt}. To dispute this charge, phone our billing team within {hrs}. Please keep your computer on during the call."]),
    ("Mailbox storage full", ["Your mailbox has exceeded its quota and incoming messages are on hold. Release your messages and upgrade storage at [link].", "{hi}, 7 messages failed to deliver due to a server error. Recover messages by validating your email account: [link]"]),
    ("Password expires {day}", ["Your email password expires in {hrs}. Keep the same password by confirming it here: [link]. IT Helpdesk", "IT Support: all staff must re-validate their login on the new portal [link] or lose email access {day}."]),
    ("Scan to re-enable authenticator", ["Your multi-factor authentication has expired. Scan the attached QR code with your phone and sign in to restore access within {hrs}.", "Security upgrade: open the attached image and scan the QR code to keep your {svc} account active."]),
    ("Work from home offer", ["Congratulations {name}, you have been selected for a part time job paying {amt} a day. No interview needed. Pay the refundable registration fee at [link] to start.", "Earn money by liking videos from home. Contact our manager on Telegram and deposit {amt} to unlock tasks and withdraw profits."]),
    ("I have access to your device", ["I recorded you through your webcam. Send {amt} in Bitcoin to my wallet within {hrs} or I will share the video with all your contacts.", "Your system was hacked and I copied your files. Pay in bitcoin and I will delete everything. Do not contact the police."]),
    ("Investment opportunity", ["Double your crypto in 7 days with guaranteed returns. Connect your wallet and enter your recovery phrase at [link].", "I am a lawyer handling the estate of a late client who shares your surname. You can receive {big}. Reply with your full name, address and bank details."]),
    ("New voicemail", ["You have 1 new voice message, duration 00:42. Listen here: [link]. Sign in with your email to play.", "Missed call from your manager. Play voicemail [link]. Access requires your mailbox password."]),
    ("Help, I'm stranded", ["I'm travelling and my wallet and phone were stolen. Could you lend me {amt}? Please send it by money transfer, I'll repay you as soon as I'm back. {name}", "Hi, sorry to bother you, I'm in hospital and cannot use my phone. I need {amt} urgently, can you send it to this account? {name}"]),
]

LEGITIMATE: list[tuple[str, list[str]]] = [
    ("Meeting {day}", ["{hi}, the weekly sync moves to {time} on {day}. The agenda is attached. {bye}, {name}", "{hi}, can we meet {day} at {time} to go over {proj}? Let me know if that works. {bye}, {name}"]),
    ("Re: {proj}", ["{hi}, I've finished my part of {proj} and pushed the changes. Could you have a look when you get a chance? {bye}, {name}", "Looks good to me. Two small comments on {proj}, otherwise ready to go. {name}"]),
    ("Your verification code", ["Your verification code is {code}. It expires in 10 minutes. We will never ask you for this code. If you didn't request it, you can ignore this email.", "{code} is your {svc} security code. Don't share it with anyone."]),
    ("Reset your password", ["We received a request to reset the password for your {svc} account. If this was you, use this link: [link]. If you didn't ask for this, no action is needed and your password stays the same.", "You asked to reset your {svc} password. The link below is valid for one hour. [link] Didn't request this? You can safely ignore it."]),
    ("Your password was changed", ["The password for your {svc} account was changed on {day} at {time}. If this was you, there is nothing else to do.", "This is a confirmation that your {svc} password was updated successfully."]),
    ("New sign-in to {svc}", ["We noticed a new sign-in to your {svc} account from Chrome on Windows. If this was you, you don't need to do anything. If not, open the app and review your devices.", "New login from Chennai, India on {day}. If this was you, no action is required."]),
    ("Your order {num} has shipped", ["Good news, order {num} is on its way and should arrive {day}. Track it any time in the app: [link]. {bye}, {co}", "{hi} {name}, your parcel will be delivered {day} between {time} and 6 pm by {carrier}. No signature is needed."]),
    ("Receipt for your payment", ["Thanks for your payment of {amt} to {co}. Your receipt number is {num}. No further action is required.", "We've received your payment of {amt}. A copy of the receipt is attached for your records."]),
    ("Invoice {num}", ["{hi}, please find attached invoice {num} for {amt} for work completed last month. Payment terms are 30 days, bank details are unchanged. {bye}, {co}", "{hi}, attached is this month's invoice from {co}. Let me know if you have any questions. {bye}, {name}"]),
    ("Reminder: invoice {num} due {day}", ["{hi}, a friendly reminder that invoice {num} is due on {day}. If you've already paid, please ignore this message. {bye}, {co}", "{hi} {name}, could you confirm when invoice {num} will be paid? Same account as always. {bye}"]),
    ("Monthly statement is ready", ["Your {bank} statement is now available. Log in to the app or website as usual to view it. We never ask for your PIN or password by email.", "{bank}: {amt} was debited from your account ending 4471 on {day}. If you did not make this transaction, call the number on the back of your card."]),
    ("Exam timetable", ["Dear students, the end semester timetable is published on the student portal. Hall tickets can be collected from {day}. Office of the Controller of Examinations", "Dear students, internal marks have been uploaded. Raise any corrections with your class advisor before {day}."]),
    ("Fee payment reminder", ["Dear students, the last date for paying semester fees is {day}. Pay through the student portal or at the accounts office. Accounts Section", "Dear parent, the bus fee for this term is due on {day}. Please contact the school office with any questions."]),
    ("Holiday notice", ["{hi}, the office will be closed on {day} for the public holiday. Regular hours resume the day after. HR", "The library will close early at {time} on {day}. Please return borrowed books at the front desk."]),
    ("Interview on {day}", ["Dear {name}, thank you for applying to {co}. We'd like to invite you to an interview on {day} at {time}. Please reply to confirm. {bye}, HR team", "{hi} {name}, following our call, your second interview is with the engineering team on {day}. It will take about an hour."]),
    ("{name} shared a document", ["{hi}, I've shared {proj} with you in the team folder. Feel free to add comments. {bye}, {name}", "{name} invited you to edit {proj}. Open in Docs: [link]"]),
    ("Planned maintenance", ["{svc} will be unavailable on {day} from {time} for scheduled maintenance. You don't need to do anything. IT Services", "{hi}, we are updating the VPN server {day} evening. You may see a short disconnection. IT helpdesk ext. 2210"]),
    ("Password policy reminder", ["Reminder from IT: passwords must be changed every 90 days. Use the normal Ctrl+Alt+Del menu on your computer. We will never send you a link to do this.", "{hi}, security awareness training is due by {day}. You can find it in the usual learning portal under your courses."]),
    ("Weekly newsletter", ["This week: five recipes for busy evenings, a guide to indoor plants and our reader photo contest. Read online [link]. Unsubscribe at any time.", "What's new in {proj}: release notes, community events and a tutorial for beginners. You're receiving this because you subscribed."]),
    ("Weekend sale", ["Save 20% on shoes and bags this weekend at {co}. Shop now [link]. Terms apply. Unsubscribe here.", "New arrivals are in store. Show this email for free coffee on {day}. {co}"]),
    ("Dinner on {day}?", ["Hey {name}, are you free {day} evening? A few of us are going for dinner around {time}. Let me know!", "Happy birthday {name}! Hope you have a great day. Let's catch up soon."]),
    ("Urgent: server down", ["{hi}, production is returning errors since {time}. I've rolled back the last release and I'm checking the logs. Join the incident call if you're on duty. {name}", "Urgent, please review {proj} before {time}, the client call is right after. {bye}, {name}"]),
    ("Leave request", ["{hi}, I'd like to take leave on {day} for a family function. {name} will cover for me. {bye}", "Your leave request for {day} has been approved. HR"]),
    ("Payslip for this month", ["{hi}, your payslip is available in the HR portal. Please contact payroll with any questions. HR", "Salaries for this month will be credited on {day}. Payslips will follow in the portal as usual. Accounts"]),
    ("Appointment confirmation", ["Your appointment with {boss} is confirmed for {day} at {time}. Please arrive 10 minutes early. Reply to reschedule.", "Reminder: dental check-up on {day} at {time}. Call the clinic if you need to change it."]),
    ("Your subscription renews soon", ["Your {svc} plan renews on {day} for {amt}. You can change or cancel your plan in account settings at any time. No action is needed to continue.", "Thanks for being a member. Your annual {svc} plan was renewed for {amt}. View your invoice in your account."]),
    ("Pull request {num}", ["{name} requested your review on {proj}. 4 files changed. View it on GitHub: [link]", "Build {num} passed on main. All 214 tests succeeded."]),
    ("Gift idea for {name}", ["{hi}, we're collecting for {name}'s farewell gift. If you'd like to contribute, drop by my desk before {day}. {bye}", "{hi}, the team chose a gift card for {name}. I've already bought it, please sign the card by {day}. {bye}"]),
]


def _fill(text: str, rng: random.Random) -> str:
    for key, options in SLOTS.items():
        token = "{" + key + "}"
        while token in text:
            text = text.replace(token, rng.choice(options), 1)
    return text


def generate(per_class: int, seed: int = 42) -> list[tuple[str, str, int]]:
    """Return unique (subject, body, label) rows; subjects are sometimes dropped or lower-cased."""
    rng = random.Random(seed)
    rows: list[tuple[str, str, int]] = []
    for label, bank in ((1, PHISHING), (0, LEGITIMATE)):
        seen: set[str] = set()
        for i in range(per_class * 4):
            subject, bodies = bank[i % len(bank)]
            subject, body = _fill(subject, rng), _fill(rng.choice(bodies), rng)
            if rng.random() < 0.25:
                subject = ""
            if body in seen:
                continue
            seen.add(body)
            rows.append((subject, body, label))
            if len(seen) >= per_class:
                break
    return rows

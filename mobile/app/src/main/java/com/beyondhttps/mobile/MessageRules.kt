package com.beyondhttps.mobile

data class MessageSignal(val title: String, val explanation: String)

/** Lightweight, on-device clues. These are indicators, never a verdict that a message is malicious. */
object MessageRules {
    private val rules = listOf(
        Triple("Urgency or threat", listOf("act now", "immediately", "urgent", "within 24 hours", "account suspended", "will be closed", "final warning", "limited time", "immediate action required"), "The message pressures you to act quickly or threatens a consequence."),
        Triple("Credentials or verification", listOf("verify your account", "confirm your password", "login details", "one-time password", " otp", "security code", "account verification", "reset your credentials"), "It asks for credentials, a one-time code, or account verification."),
        Triple("Payment pressure", listOf("payment required", "pay a fee", "gift card", "wire transfer", "crypto", "cryptocurrency", "claim your refund", "processing fee", "pending payment"), "It mentions an unusual payment, fee, gift card, or cryptocurrency."),
        Triple("Unexpected reward", listOf("you have won", "you won a prize", "claim your prize", "free iphone", "selected as a winner", "lucky winner", "cash prize"), "It promises an unexpected prize or reward."),
        Triple("Delivery & package hold", listOf("package held", "delivery attempt failed", "update delivery address", "customs fee", "reschedule delivery", "invalid postal code", "missing street number", "parcel suspended", "failed attempt to deliver"), "It references an undelivered package or address update, a common delivery smishing pretext."),
        Triple("Banking or utility cutoff", listOf("kyc update", "kyc expired", "electricity bill", "power disconnected", "unauthorized transaction", "debit alert", "refund approved", "bill unpaid"), "It threatens utility cutoff or claims urgent banking/KYC action is needed."),
        Triple("Job or task investment", listOf("part-time job", "daily earnings", "telegram task", "daily income", "work from home job", "guaranteed profit", "deposit usdt", "commission task"), "It promises easy daily income for rating tasks or online Telegram/crypto jobs."),
        Triple("QR code verification trap", listOf("scan the qr", "scan qr code", "scan this code to receive", "scan to accept payment", "qr code to verify"), "It asks you to scan a QR code to receive money. Genuine incoming transfers never require scanning a QR code."),
    )

    fun inspect(text: String): List<MessageSignal> {
        val lower = text.lowercase()
        return rules.mapNotNull { (title, phrases, explanation) ->
            if (phrases.any(lower::contains)) MessageSignal(title, explanation) else null
        }
    }
}

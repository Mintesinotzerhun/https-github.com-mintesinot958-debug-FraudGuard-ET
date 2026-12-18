import 'dart:math';

enum Verdict { verified, suspicious, likelyFake }

enum RiskLevel { low, medium, high }

enum Action { allow, stepUp, hold, block }

enum ScamLabel { safe, suspicious, scam }

class VerifyInput {
  final String provider, txId, sender, receiver;
  final double amount;
  final String? imageHash;
  VerifyInput(
      {required this.provider,
      required this.txId,
      required this.amount,
      this.sender = '',
      this.receiver = '',
      this.imageHash});
}

class VerifyResult {
  final Verdict verdict;
  final int score;
  final List<String> reasons;
  VerifyResult(this.verdict, this.score, this.reasons);
}

class TxInput {
  final double amount;
  final int hour, accountAgeDays, txCount24h;
  final bool newRecipient, simChanged;
  TxInput(
      {required this.amount,
      required this.hour,
      required this.accountAgeDays,
      required this.txCount24h,
      required this.newRecipient,
      required this.simChanged});
}

class TxResult {
  final int score;
  final RiskLevel level;
  final Action action;
  final List<String> rules;
  TxResult(this.score, this.level, this.action, this.rules);
}

class ScamResult {
  final int score;
  final ScamLabel label;
  final List<String> reasons;
  ScamResult(this.score, this.label, this.reasons);
}

class PaymentSmsAnalysis {
  final bool isPaymentRelated;
  final int score;
  final ScamLabel label;
  final List<String> reasons;

  PaymentSmsAnalysis({
    required this.isPaymentRelated,
    required this.score,
    required this.label,
    required this.reasons,
  });
}

class ParsedReceipt {
  final String? txId;
  final double? amount;
  final List<String> phones;
  final String? recipientName;
  final String? accountNumber;
  final String? payerPhone;
  final String? qrDestination;

  ParsedReceipt({
    required this.txId,
    required this.amount,
    required this.phones,
    required this.recipientName,
    required this.accountNumber,
    required this.payerPhone,
    required this.qrDestination,
  });
}

class _K {
  final int w;
  final String why;
  const _K(this.w, this.why);
}

class FraudEngine {
  // ASSUMED ID formats - replace with real provider formats.
  static const formats = {
    'Telebirr': r'^[A-Z0-9]{10}$',
    'CBE': r'^FT[A-Z0-9]{10}$',
    'M-Pesa': r'^[A-Z0-9]{10}$',
  };
  static final _phoneRe = RegExp(r'^(\+251|251|0)?[79]\d{8}$');

  // MOCK provider ledger. Swap with a real VerificationProvider API call later.
  static const Map<String, Map<String, double>> _ledger = {
    'Telebirr': {'CE12ABC3XY': 1500.0, 'DEMO000001': 2500.0},
    'CBE': {'FT24100ABCDE': 5000.0},
    'M-Pesa': {'QK12345678': 800.0},
  };
  static final Set<String> _seenTx = {};
  static final Set<String> _seenImg = {};

  static String maskPhone(String p) {
    final cleaned = p.trim().replaceAll(RegExp(r'\s+'), '');
    if (cleaned.isEmpty) return '-';

    final digits = cleaned.replaceAll(RegExp(r'[^0-9]'), '');
    if (digits.length <= 4) return cleaned;

    if (cleaned.startsWith('+251')) {
      final local = digits.substring(3);
      if (local.length <= 4) return cleaned;
      return '+251${local.substring(0, 2)}****${local.substring(local.length - 2)}';
    }

    if (cleaned.startsWith('251')) {
      final local = digits.substring(3);
      if (local.length <= 4) return cleaned;
      return '251${local.substring(0, 2)}****${local.substring(local.length - 2)}';
    }

    if (cleaned.startsWith('0')) {
      final local = digits.substring(1);
      if (local.length <= 4) return cleaned;
      return '0${local.substring(0, 2)}****${local.substring(local.length - 2)}';
    }

    return '${digits.substring(0, 2)}****${digits.substring(digits.length - 2)}';
  }

  // ---------- Receipt OCR parsing ----------
  static ParsedReceipt parseReceipt(String text, {String? qrData}) {
    final normalized = _normalizeDigits(text)
        .replaceAll('\u066c', ',')
        .replaceAll('\u066b', '.');
    final up = normalized.toUpperCase();
    String? id;
    final labeledId = RegExp(
      r'(?:TRANSACTION(?:\s*(?:ID|REFERENCE(?:\s*(?:NO\.?|NUMBER))?|NO\.?|NUMBER))?|'
      r'TXN(?:\s*(?:ID|NO\.?|NUMBER|REF))?|'
      r'REF(?:ERENCE)?\.?(?:\s*(?:NO\.?|NUMBER|ID))?|'
      r'RECEIPT(?:\s*(?:ID|NO\.?|NUMBER))?|'
      r'ማጣቀሻ(?:\s*ቁጥር)?|ግብይት\s*መለያ)\s*[:#-]?\s*([A-Z0-9-]{6,32})',
      caseSensitive: false,
    ).firstMatch(up);
    if (labeledId != null) {
      id = labeledId.group(1)!.replaceAll('-', '');
    }
    for (final m in RegExp(r'\b[A-Z0-9]{10,12}\b').allMatches(up)) {
      if (id != null) break;
      final s = m.group(0)!;
      if (RegExp(r'[A-Z]').hasMatch(s) && RegExp(r'\d').hasMatch(s)) {
        id = s;
        break;
      }
    }
    double? amt;
    final amountPattern = r'([0-9][0-9,]*(?:\.[0-9]+)?)';
    final currency = RegExp(
      '(?:ETB|BIRR|ብር)\\s*$amountPattern|$amountPattern\\s*(?:ETB|BIRR|ብር)',
      caseSensitive: false,
    ).firstMatch(up);
    final labeledAmount = currency == null
        ? RegExp(
            '(?:AMOUNT|TOTAL|ጠቅላላ\\s*መጠን|መጠን|የተላከው\\s*ገንዘብ)\\s*[:#-]?\\s*$amountPattern',
            caseSensitive: false,
          ).firstMatch(up)
        : null;
    final amountMatch = currency ?? labeledAmount;
    if (amountMatch != null) {
      final rawAmount = currency != null
          ? (currency.group(1) ?? currency.group(2))!
          : labeledAmount!.group(1)!;
      amt = double.tryParse(rawAmount.replaceAll(',', ''));
    }

    final qrUri = qrData == null ? null : Uri.tryParse(qrData.trim());
    String? queryValue(Iterable<String> names) {
      if (qrUri == null) return null;
      for (final entry in qrUri.queryParameters.entries) {
        if (names.contains(entry.key.toLowerCase()) &&
            entry.value.trim().isNotEmpty) {
          return entry.value.trim();
        }
      }
      return null;
    }

    id ??= queryValue(const {
      'tr',
      'ref',
      'reference',
      'transactionid',
      'transaction_id',
      'txid',
    });
    final qrAmount = queryValue(const {'am', 'amount', 'value'});
    amt ??= qrAmount == null
        ? null
        : double.tryParse(qrAmount.replaceAll(',', '').trim());

    String? labeledValue(String labels) {
      final match = RegExp(
        '^(?:$labels)\\s*[:#-]\\s*(.{2,80})\$',
        caseSensitive: false,
        multiLine: true,
      ).firstMatch(normalized);
      return match?.group(1)?.trim();
    }

    final recipientName = labeledValue(
          r'RECIPIENT|RECEIVER|BENEFICIARY|PAYEE|TO|ተቀባይ',
        ) ??
        queryValue(const {
          'pn',
          'payee',
          'recipient',
          'receiver',
          'beneficiary',
          'merchant',
          'name',
        });
    final labeledAccount = RegExp(
      r'(?:ACCOUNT(?:\s*(?:NUMBER|NO\.?))?|A/C|ACCT)\s*[:#-]?\s*([A-Z0-9-]{6,32})\b',
      caseSensitive: false,
    ).firstMatch(up);
    final accountNumber = labeledAccount?.group(1) ??
        queryValue(const {
          'account',
          'accountnumber',
          'account_number',
          'acct',
          'iban'
        });

    final labeledPayerPhone = RegExp(
      r'(?:PAYER\s*(?:PHONE|MOBILE|NUMBER)|PHONE\s*(?:NUMBER)?)\s*[:#-]?\s*((?:\+?251|00251|0)?[79][0-9\s-]{7,16})',
      caseSensitive: false,
    ).firstMatch(normalized);
    final payerPhone = labeledPayerPhone?.group(1)?.replaceAll(
              RegExp(r'[\s-]'),
              '',
            ) ??
        queryValue(const {'payerphone', 'payer_phone'});

    final phoneText = _normalizeDigits(text);
    final phones = RegExp(r'(?:\+251|0)[79]\d{8}')
        .allMatches(phoneText)
        .map((m) => m.group(0)!)
        .toList();
    final cleanedQrData = qrData?.trim() ?? '';
    final qrDestination = cleanedQrData.isNotEmpty
        ? cleanedQrData
        : RegExp(r'https?://[^\s<>"\]]+', caseSensitive: false)
            .firstMatch(normalized)
            ?.group(0)
            ?.replaceAll(RegExp(r'[),.;]+$'), '');
    return ParsedReceipt(
      txId: id,
      amount: amt,
      phones: phones,
      recipientName: recipientName,
      accountNumber: accountNumber,
      payerPhone: payerPhone,
      qrDestination: qrDestination,
    );
  }

  static String _normalizeDigits(String text) {
    final output = StringBuffer();
    for (final rune in text.runes) {
      final digit = switch (rune) {
        >= 0x0660 && <= 0x0669 => rune - 0x0660,
        >= 0x06F0 && <= 0x06F9 => rune - 0x06F0,
        _ => null,
      };
      output.write(digit ?? String.fromCharCode(rune));
    }
    return output.toString();
  }

  // ---------- Module 1: receipt verification ----------
  static VerifyResult verifyReceipt(VerifyInput v) {
    int s = 0;
    final r = <String>[];
    final id = v.txId.trim().toUpperCase();
    final key = '${v.provider}:$id';

    if (!RegExp(formats[v.provider]!).hasMatch(id)) {
      s += 35;
      r.add('Transaction ID format does not match ${v.provider}.');
    }
    final rec = _ledger[v.provider]?[id];
    if (rec == null) {
      s += 40;
      r.add('Transaction not found at provider (mock lookup).');
    } else if ((rec - v.amount).abs() > 0.01) {
      s += 45;
      r.add(
          'Amount differs from provider record (ETB ${rec.toStringAsFixed(2)}).');
    } else {
      r.add('Provider record matches ID and amount.');
    }
    if (_seenTx.contains(key)) {
      s += 50;
      r.add('This transaction ID was already used to claim a payment.');
    }
    if (v.imageHash != null && _seenImg.contains(v.imageHash)) {
      s += 30;
      r.add('Same receipt image was submitted before.');
    }
    for (final p in [v.sender, v.receiver]) {
      if (p.trim().isNotEmpty && !_phoneRe.hasMatch(p.replaceAll(' ', ''))) {
        s += 10;
        r.add(
            'Phone number "${maskPhone(p)}" is not a valid Ethiopian mobile number.');
      }
    }
    if (v.amount <= 0) {
      s += 20;
      r.add('Amount must be positive.');
    }
    _seenTx.add(key);
    if (v.imageHash != null) _seenImg.add(v.imageHash!);

    s = min(s, 100);
    final verdict = s < 30
        ? Verdict.verified
        : (s < 60 ? Verdict.suspicious : Verdict.likelyFake);
    return VerifyResult(verdict, s, r);
  }

  // ---------- Module 2: transaction risk scoring (rules) ----------
  static TxResult scoreTransaction(TxInput t) {
    int s = 0;
    final r = <String>[];
    void add(int p, String why) {
      s += p;
      r.add(why);
    }

    if (t.amount >= 50000) add(25, 'High amount (>= ETB 50,000)');
    if (t.accountAgeDays < 7 && t.amount >= 10000)
      add(25, 'New account with large transfer');
    if (t.hour < 5 || t.hour >= 23) add(10, 'Night-time activity');
    if (t.txCount24h >= 10) add(20, 'High velocity: 10+ transfers in 24h');
    if (t.amount >= 90000 && t.amount < 100000)
      add(15, 'Amount just under assumed limit (structuring)');
    if (t.simChanged && t.amount >= 5000)
      add(30, 'Recent SIM change + sizeable transfer (SIM-swap risk)');
    if (t.newRecipient && t.amount >= 20000)
      add(10, 'Large transfer to new recipient');

    s = min(s, 100);
    final level =
        s < 30 ? RiskLevel.low : (s < 60 ? RiskLevel.medium : RiskLevel.high);
    final action = s < 30
        ? Action.allow
        : s < 60
            ? Action.stepUp
            : s < 80
                ? Action.hold
                : Action.block;
    return TxResult(s, level, action, r);
  }

  // ---------- Module 3: scam message checker ----------
  static const Map<String, _K> _kw = {
    // English
    'you won': _K(25, 'Prize / lottery bait'),
    'congratulations': _K(15, 'Prize / lottery bait'),
    'prize': _K(20, 'Prize / lottery bait'),
    'lottery': _K(25, 'Prize / lottery bait'),
    'account blocked': _K(30, 'Threatens account suspension'),
    'has been suspended': _K(30, 'Threatens account suspension'),
    'verify your account': _K(30, 'Asks you to verify your account'),
    'otp': _K(30, 'Asks for OTP / PIN / password'),
    'your pin': _K(30, 'Asks for OTP / PIN / password'),
    'password': _K(30, 'Asks for OTP / PIN / password'),
    'urgent': _K(15, 'Creates false urgency'),
    'send back': _K(30, 'Wrong-transfer reversal scam'),
    'wrong number': _K(25, 'Wrong-transfer reversal scam'),
    'by mistake': _K(20, 'Wrong-transfer reversal scam'),
    'bit.ly': _K(20, 'Shortened link'),
    'tinyurl.com': _K(20, 'Shortened link'),
    't.co': _K(20, 'Shortened link'),
    'cutt.ly': _K(20, 'Shortened link'),
    // Amharic
    'አሸንፈዋል': _K(25, 'Prize / lottery bait'),
    'አሸናፊ ነዎት': _K(25, 'Prize / lottery bait'),
    'እጣ ደርሶዎታል': _K(25, 'Prize / lottery bait'),
    'ተሸልመዋል': _K(25, 'Prize / lottery bait'),
    'ሽልማት': _K(20, 'Prize / lottery bait'),
    'ሎተሪ': _K(25, 'Prize / lottery bait'),
    'አካውንትዎ ታግዷል': _K(30, 'Threatens account suspension'),
    'መለያዎ ታግዷል': _K(30, 'Threatens account suspension'),
    'አካውንትዎ ይታገዳል': _K(30, 'Threatens account suspension'),
    'መለያዎን ያረጋግጡ': _K(30, 'Asks you to verify your account'),
    'ፒን': _K(30, 'Asks for OTP / PIN / password'),
    'ኦቲፒ': _K(30, 'Asks for OTP / PIN / password'),
    'የይለፍ ቃል': _K(30, 'Asks for OTP / PIN / password'),
    'የማረጋገጫ ኮድ': _K(30, 'Asks for OTP / PIN / password'),
    'ኮዱን ይላኩ': _K(30, 'Asks for OTP / PIN / password'),
    'ኮድዎን ያስገቡ': _K(30, 'Asks for OTP / PIN / password'),
    'በአስቸኳይ': _K(15, 'Creates false urgency'),
    'አሁኑኑ': _K(15, 'Creates false urgency'),
    'ወዲያውኑ': _K(15, 'Creates false urgency'),
    'ገንዘብ መልሱ': _K(30, 'Wrong-transfer reversal scam'),
    'ገንዘቡን ይመልሱ': _K(30, 'Wrong-transfer reversal scam'),
    'ብሩን ይመልሱ': _K(30, 'Wrong-transfer reversal scam'),
    'በስህተት': _K(20, 'Wrong-transfer reversal scam'),
    // Afan Oromo
    'injifatteetta': _K(25, 'Prize / lottery bait'),
    'badhaasa': _K(20, 'Prize / lottery bait'),
    'cufameera': _K(30, 'Threatens account suspension'),
    'ariifachiisaa': _K(15, 'Creates false urgency'),
    'icciitii': _K(30, 'Asks for OTP / PIN / password'),
    'maallaqa deebisi': _K(30, 'Wrong-transfer reversal scam'),
    // Tigrinya
    'ሕሳብካ ተዓጽዩ': _K(30, 'Threatens account suspension'),
    'ቀልጢፍካ': _K(15, 'Creates false urgency'),
    'ሚስጥራዊ ቁጽሪ': _K(30, 'Asks for OTP / PIN / password'),
  };

  static String _normalizeMessage(String text) => text.toLowerCase().replaceAll(
        RegExp(r'[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]'),
        '',
      );

  static ScamResult checkMessage(String text) {
    final low = _normalizeMessage(text);
    int s = 0;
    final why = <String>{};
    _kw.forEach((k, v) {
      if (low.contains(k)) {
        s += v.w;
        why.add(v.why);
      }
    });
    if (RegExp(r'https?://|www\.').hasMatch(low)) {
      s += 15;
      why.add('Contains a link');
    }
    s = min(s, 100);
    final label = s < 25
        ? ScamLabel.safe
        : (s < 55 ? ScamLabel.suspicious : ScamLabel.scam);
    return ScamResult(s, label, why.toList());
  }

  static PaymentSmsAnalysis analyzePaymentSms(String text) {
    final normalized = _normalizeMessage(text);
    final isPaymentRelated = RegExp(
      r'\b(payment|paid|transfer|transaction|credited|credit|debited|debit|deposit|withdrawal|balance|telebirr|cbe|mpesa|m-pesa|awash|dashen|abyssinia|coop|etb|birr)\b|ብር|ገንዘብ|ተቀብለዋል|ተልኳል|ተልኮልዎታል|ክፍያ',
      caseSensitive: false,
    ).hasMatch(normalized);
    if (!isPaymentRelated) {
      return PaymentSmsAnalysis(
        isPaymentRelated: false,
        score: 0,
        label: ScamLabel.safe,
        reasons: const [],
      );
    }

    final result = checkMessage(text);
    var score = result.score;
    final reasons = <String>[...result.reasons];
    final claimsPayment = RegExp(
      r'\b(received|credited|paid|payment successful|sent you|transferred to)\b|ተቀብለዋል|ተልኳል|ተልኮልዎታል',
      caseSensitive: false,
    ).hasMatch(normalized);
    final asksForReturn = RegExp(
      r'\b(send|pay|transfer|return|refund)\b.{0,30}\b(back|again|refund|money)\b|\bwrong (transfer|payment)\b|(?:ገንዘብ|ገንዘቡ|ብር|ብሩ).{0,20}(?:መልሱ|ይመልሱ|ይመልስ)|(?:መልሱ|ይመልሱ|ይመልስ).{0,20}(?:ገንዘብ|ገንዘቡ|ብር|ብሩ)',
      caseSensitive: false,
    ).hasMatch(normalized);
    if (claimsPayment && asksForReturn && score < 55) {
      score = 55;
      reasons.add('Requests money back after claiming a payment was sent.');
    }

    score = min(score, 100);
    final label = score < 25
        ? ScamLabel.safe
        : score < 55
            ? ScamLabel.suspicious
            : ScamLabel.scam;
    if (reasons.isEmpty) {
      reasons.add(
          'No obvious scam phrases found; verify the payment in your official app.');
    }
    return PaymentSmsAnalysis(
      isPaymentRelated: true,
      score: score,
      label: label,
      reasons: reasons,
    );
  }
}

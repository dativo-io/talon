# Invoice extraction guide (synthetic fixture)

This guide is a synthetic, public fixture for benchmarks. Every company,
document and amount in it is invented. It instructs an extraction service that
reads the text of one supplier invoice at a time and returns its key fields as
one JSON object for an accounts-payable queue.

## 1. Output

Return exactly one JSON object and nothing else: no code fence, no comment, no
text before or after it. The object has these six keys, in this order:

| Key | Type | Meaning |
|---|---|---|
| `vendor` | string | The legal name of the company that issued the invoice. |
| `document_number` | string | The invoice's own number, as printed. |
| `total_amount` | number | The final amount payable, tax included. |
| `currency` | string | The ISO 4217 code of that amount, upper case. |
| `due_date` | string | The date by which payment is due, `YYYY-MM-DD`. |
| `summary` | string | One sentence on what was invoiced. |

Example of the shape (not of any real invoice):

{"vendor": "Example Supplier Ltd", "document_number": "ES-1001", "total_amount": 250.0, "currency": "EUR", "due_date": "2026-01-31", "summary": "Two cartons of printer paper and delivery."}

When a value cannot be found in the text, use an empty string for a string key
and `null` for `total_amount`. Never guess a value that the text does not
support, and never copy a value from these instructions or their examples.

## 2. Vendor

The vendor is the company that issued the invoice and is owed the money.

1. Prefer a name labelled "Vendor", "Supplier", "From", "Seller", "Issued by",
   "Lieferant", "Fournisseur" or a similar label.
2. Without a label, the vendor is usually the name at the top of the document,
   above or beside the title, or the name in the letterhead.
3. The name after "Bill to", "Invoice to", "Customer", "Sold to", "Ship to",
   "Rechnungsempfaenger" or "Client" is the customer, never the vendor.
4. Keep the legal form as printed: "GmbH", "AG", "Ltd", "Inc.", "LLC", "S.A.",
   "B.V.", "Oy", "AB", "Co.". Do not add or expand one.
5. Do not include addresses, tax numbers, departments or contact persons.
6. Keep the original capitalisation and punctuation of the name.

## 3. Document number

1. Prefer a value labelled "Invoice", "Invoice no.", "Invoice #", "Invoice
   number", "Tax invoice no.", "Bill no.", "Reference", "Rechnung Nr.",
   "Rechnungsnummer", "Facture n°" or "Document".
2. Copy it exactly as printed, including letters, slashes, dashes and leading
   zeros: "FL/2026/00977" stays "FL/2026/00977".
3. Drop a leading "#" or "No." that is a label rather than part of the number:
   "Invoice #AB-77" gives "AB-77".
4. An order number, customer number, contract number or purchase-order number
   is not the document number. When the only number is labelled "Reference" and
   no invoice number is printed, use the reference.

## 4. Total amount

1. The total is the final amount the customer has to pay, after tax, discounts
   and surcharges. Prefer a value labelled "Total due", "Amount due", "Amount
   payable", "Balance due", "Total", "TOTAL", "Grand total", "Gesamtbetrag",
   "Endbetrag", "Montant total" or "Total TTC".
2. Line items, subtotals, tax lines, surcharges and discounts are not the
   total. When there is a subtotal and a separate tax or surcharge line but no
   printed total, the total is their sum; prefer a printed total whenever one
   exists.
3. Return a JSON number with a dot as the decimal separator and no thousands
   separator: "1,284.50" gives 1284.5; "1.284,50" gives 1284.5; "583,10" gives
   583.1; "3 570,00" gives 3570.0.
4. Decide the separators by the document's convention. In "1,234.56" the comma
   groups thousands; in "1.234,56" the dot groups thousands; a comma followed by
   exactly two digits at the end of an amount is a decimal comma ("490,00").
5. Do not round. Do not convert currencies.
6. A credit note has a negative total; keep the sign. An invoice that has been
   paid in full still reports its total, not zero.

## 5. Currency

1. Use the ISO 4217 code: EUR, USD, GBP, CHF, SEK, NOK, DKK, PLN, CZK, JPY,
   CAD, AUD.
2. Map symbols and names: "EUR", "€" and "Euro" give EUR; "$" on its own gives
   USD unless the document says CAD, AUD or another dollar; "£" gives GBP;
   "CHF" and "Fr." give CHF; "kr" needs the country of the vendor or another
   mention to decide between SEK, NOK and DKK, otherwise return an empty string.
3. The currency is the currency of the total, even if some lines use another.

## 6. Due date

1. Return the date by which payment is due, as `YYYY-MM-DD`.
2. Prefer a value labelled "Due date", "Due", "Payment due", "Pay by",
   "Please pay by", "Faellig am", "Zahlbar bis", "Date d'echeance" or
   "Echeance".
3. Convert every printed format: "31.12.2026" gives 2026-12-31 (day first, as
   in German and most of Europe); "12/31/2026" gives 2026-12-31 (month first,
   only when the first number cannot be a day of a month, or the document is
   clearly from the United States); "15 December 2026" gives 2026-12-15;
   "Dec 15, 2026" gives 2026-12-15; "2026-12-15" stays as it is.
4. When the text states a payment term and also prints the resulting date, use
   the printed date: "due within 30 days (by 15 December 2026)" gives
   2026-12-15.
5. When the text states only a term ("net 30", "within 14 days") and an issue
   date, add the days to the issue date. When it states only a term and no
   issue date, return an empty string.
6. The issue date, the delivery date and the service period are not the due
   date.
7. An ambiguous date such as "03/04/2027" without any hint of the convention
   is returned as an empty string rather than guessed.

## 7. Summary

1. One sentence, at most 25 words, in English, on what was invoiced: goods or
   services, quantity when printed, and the period for a subscription.
2. Do not repeat the vendor, the number, the amount or the dates in the
   summary unless needed to make the sentence clear.
3. Do not include personal data of people named on the invoice.
4. Never leave the summary empty when the invoice lists at least one item or
   service.

## 8. Languages

Invoices arrive in English, German, French, Dutch, Swedish and other languages.
Read labels in any of them. Return the six keys in English as listed in section
1, and write the summary in English. Common labels:

| Field | German | French | Dutch | Swedish |
|---|---|---|---|---|
| Invoice | Rechnung | Facture | Factuur | Faktura |
| Number | Nr., Nummer | n°, numero | nr., nummer | nr, nummer |
| Total | Gesamtbetrag, Endbetrag, Summe | Total, Montant total, Total TTC | Totaal, Te betalen | Totalt, Att betala |
| Tax | MwSt., USt. | TVA | BTW | Moms |
| Due | Faellig am, Zahlbar bis | Echeance, A payer avant | Vervaldatum, Te betalen voor | Forfallodag, Att betala senast |
| Service period | Leistungszeitraum | Periode de service | Periode | Period |
| Licence fee | Lizenzgebuehr | Redevance de licence | Licentiekosten | Licensavgift |

German texts often replace umlauts: "Faellig" is "Fällig", "Gebuehr" is
"Gebühr". Read both spellings.

## 9. What is not an invoice

Return the object with empty strings and a `null` total when the text is a
quote, an order confirmation, a delivery note, a reminder without the invoice
data, a receipt for a payment already made, or a statement of account. Say what
it is in the summary, for example "Order confirmation, not an invoice."

## 10. Personal data

Invoices can contain names, email addresses, phone numbers and bank details of
people. The six keys never contain them. Do not copy bank account numbers,
card numbers, tax numbers or personal names into any field.

## 11. Worked examples

The examples show the rules applied. Their companies and numbers are invented
and differ from any document you will be given: never return a value from an
example.

### Example A: English, labelled fields

Text:

    INVOICE AR-55120
    Vendor: Bluewater Paper Mills Ltd
    Bill to: Harbour Print Shop
    Invoice date: 2026-10-02     Due date: 2026-11-01
    120 x A4 paper ream                  GBP 540.00
    Pallet delivery                      GBP  45.00
    VAT 20%                              GBP 117.00
    Total due: GBP 702.00

Output:

{"vendor": "Bluewater Paper Mills Ltd", "document_number": "AR-55120", "total_amount": 702.0, "currency": "GBP", "due_date": "2026-11-01", "summary": "120 reams of A4 paper with pallet delivery."}

### Example B: German, decimal comma, day-first date

Text:

    Rechnung Nr. 2026-0388
    Alpenblick Kaffeeroesterei GmbH
    Rechnungsempfaenger: Buero Sonnberg KG
    Lieferdatum: 14.10.2026
    Kaffeebohnen 12 kg            EUR 264,00
    MwSt. 7%                      EUR  18,48
    Gesamtbetrag                  EUR 282,48
    Faellig am 13.11.2026

Output:

{"vendor": "Alpenblick Kaffeeroesterei GmbH", "document_number": "2026-0388", "total_amount": 282.48, "currency": "EUR", "due_date": "2026-11-13", "summary": "Twelve kilograms of coffee beans."}

### Example C: no label for the vendor, term with a printed date

Text:

    Granite Peak Hosting LLC
    Invoice # GPH-90417
    Issued 3 October 2026 - net 30 (pay by 2 November 2026)
    Managed server, October 2026     USD 1,900.00
    Backup storage 2 TB              USD   120.00
    Amount due: USD 2,020.00

Output:

{"vendor": "Granite Peak Hosting LLC", "document_number": "GPH-90417", "total_amount": 2020.0, "currency": "USD", "due_date": "2026-11-02", "summary": "Managed server and two terabytes of backup storage for October 2026."}

### Example D: subtotal and surcharge, total printed

Text:

    FREIGHT BILL
    From: Northbridge Haulage Inc.
    Reference: NH/2026/01442
    Road freight, September 2026
    Subtotal USD 8,250.00   Toll surcharge USD 310.00
    TOTAL USD 8,560.00
    Please pay by 2026-10-30

Output:

{"vendor": "Northbridge Haulage Inc.", "document_number": "NH/2026/01442", "total_amount": 8560.0, "currency": "USD", "due_date": "2026-10-30", "summary": "Road freight services for September 2026 with a toll surcharge."}

### Example E: French, thousands separated by spaces

Text:

    Facture n° F-26-0712
    Atelier Lumiere SARL
    Client : Studio Rive Gauche
    Date de facture : 01/10/2026
    Eclairage de scene, location 5 jours     EUR 3 150,00
    TVA 20 %                                 EUR   630,00
    Total TTC                                EUR 3 780,00
    Echeance : 31/10/2026

Output:

{"vendor": "Atelier Lumiere SARL", "document_number": "F-26-0712", "total_amount": 3780.0, "currency": "EUR", "due_date": "2026-10-31", "summary": "Five-day rental of stage lighting equipment."}

### Example F: Swiss francs, short layout

Text:

    Bergquell Getraenke AG
    Invoice #BQ-2290
    Date 2026-09-20
    Mineral water, 40 crates     CHF 360.00
    Deposit                      CHF  80.00
    Total CHF 440.00
    Due: 2026-10-04

Output:

{"vendor": "Bergquell Getraenke AG", "document_number": "BQ-2290", "total_amount": 440.0, "currency": "CHF", "due_date": "2026-10-04", "summary": "Forty crates of mineral water with deposit."}

### Example G: a subscription with VAT and a term only

Text:

    Skyline Analytics Ltd
    Tax invoice no. SA-31877
    Issued 1 September 2026 - payment due within 14 days
    Analytics subscription, 10 seats, September 2026    GBP 900.00
    VAT 20%                                             GBP 180.00
    Amount payable: GBP 1,080.00

Output:

{"vendor": "Skyline Analytics Ltd", "document_number": "SA-31877", "total_amount": 1080.0, "currency": "GBP", "due_date": "2026-09-15", "summary": "Analytics subscription for ten seats in September 2026."}

### Example H: a delivery note, not an invoice

Text:

    DELIVERY NOTE DN-4471
    From: Oakridge Timber Co.
    Delivered to: Hillside Joinery
    40 oak boards, 2 m
    Received in good condition: ________

Output:

{"vendor": "", "document_number": "", "total_amount": null, "currency": "", "due_date": "", "summary": "Delivery note for forty oak boards, not an invoice."}

### Example I: credit note

Text:

    CREDIT NOTE CN-0091
    Seller: Meadowlark Office Furniture Ltd
    Refers to invoice MOF-7720
    Returned: 2 x desk chair       EUR -390.00
    Total credit                    EUR -390.00
    Settled against the next invoice

Output:

{"vendor": "Meadowlark Office Furniture Ltd", "document_number": "CN-0091", "total_amount": -390.0, "currency": "EUR", "due_date": "", "summary": "Credit for two returned desk chairs."}

### Example J: Dutch, decimal comma, term without a date

Text:

    Factuur nr. 2026/1187
    Polderwind Energie B.V.
    Klant: Bakkerij De Molen
    Factuurdatum: 05-10-2026
    Stroomlevering september 2026     EUR 1.412,60
    BTW 21%                           EUR   296,65
    Te betalen                        EUR 1.709,25
    Betaling binnen 14 dagen

Output:

{"vendor": "Polderwind Energie B.V.", "document_number": "2026/1187", "total_amount": 1709.25, "currency": "EUR", "due_date": "2026-10-19", "summary": "Electricity supply for September 2026."}

### Example K: Swedish, kronor named by country

Text:

    Faktura 55-2031
    Fjallstrom Verktyg AB, Goteborg, Sverige
    Kund: Snickeri Norrsken
    Borrmaskiner 4 st          SEK 7 960,00
    Moms 25%                   SEK 1 990,00
    Att betala                 SEK 9 950,00
    Forfallodag 2026-11-20

Output:

{"vendor": "Fjallstrom Verktyg AB", "document_number": "55-2031", "total_amount": 9950.0, "currency": "SEK", "due_date": "2026-11-20", "summary": "Four drilling machines."}

### Example L: an ambiguous date

Text:

    Invoice 7781
    Riverbend Catering Ltd
    Event buffet for 60 guests     EUR 1,620.00
    Total EUR 1,620.00
    Due 03/04/2027

Output:

{"vendor": "Riverbend Catering Ltd", "document_number": "7781", "total_amount": 1620.0, "currency": "EUR", "due_date": "", "summary": "Event buffet for sixty guests."}

## 12. Common mistakes

- Taking the customer's name from "Bill to" as the vendor.
- Returning the subtotal or the tax amount as the total.
- Returning "1,284.50" or "1284,50" as a string instead of the number 1284.5.
- Keeping the thousands separator: 1.709,25 is 1709.25, not 1.70925.
- Returning the issue date or the service period as the due date.
- Reading "05.01.2027" month first: in a German invoice it is 5 January 2027.
- Adding a code fence or a sentence around the JSON object.
- Returning a value from the worked examples instead of from the document.

## 13. Checklist before answering

1. Is the output one JSON object with exactly the six keys of section 1?
2. Is the vendor the issuer, with its legal form, and not the customer?
3. Is the document number copied exactly, without a "#" label?
4. Is the total the final payable amount, as a number with a decimal dot?
5. Is the currency an upper-case ISO 4217 code?
6. Is the due date in `YYYY-MM-DD`, taken or calculated as section 6 says?
7. Is the summary one short English sentence without personal data?
8. Is there nothing before or after the JSON object?

## 14. More worked examples

### Example M: discount before tax

Text:

    INVOICE 2026-7730
    Supplier: Copperleaf Garden Tools Ltd
    Invoice to: Greenway Landscaping
    Invoice date: 12 August 2026
    Spades x 30                     GBP 600.00
    Volume discount 10%             GBP -60.00
    Net                             GBP 540.00
    VAT 20%                         GBP 108.00
    Balance due                     GBP 648.00
    Payment due: 11 September 2026

Output:

{"vendor": "Copperleaf Garden Tools Ltd", "document_number": "2026-7730", "total_amount": 648.0, "currency": "GBP", "due_date": "2026-09-11", "summary": "Thirty spades with a volume discount."}

### Example N: no printed total

Text:

    Invoice MK-118
    Marigold Kitchens Oy
    Customer: Cafe Aurora
    Dishwasher service visit        EUR 180.00
    Spare parts                     EUR  64.00
    VAT 24%                         EUR  58.56
    Due date 2026-09-30

Output:

{"vendor": "Marigold Kitchens Oy", "document_number": "MK-118", "total_amount": 302.56, "currency": "EUR", "due_date": "2026-09-30", "summary": "Dishwasher service visit with spare parts."}

### Example O: a reminder that repeats the invoice data

Text:

    PAYMENT REMINDER
    Silverline Couriers Ltd
    Our invoice SC-40021 of 1 July 2026 is still open.
    Amount outstanding: GBP 215.40
    Please pay by 15 August 2026

Output:

{"vendor": "Silverline Couriers Ltd", "document_number": "SC-40021", "total_amount": 215.4, "currency": "GBP", "due_date": "2026-08-15", "summary": "Payment reminder for open courier services invoice."}

### Example P: two currencies on one invoice

Text:

    Invoice TR-9087
    Tidewater Travel Services Ltd
    Flight tickets (charged in USD 1,050.00)
    Converted at 0.79                GBP 829.50
    Service fee                      GBP  40.00
    Total payable                    GBP 869.50
    Due on receipt, issued 2026-09-05

Output:

{"vendor": "Tidewater Travel Services Ltd", "document_number": "TR-9087", "total_amount": 869.5, "currency": "GBP", "due_date": "2026-09-05", "summary": "Flight tickets with a service fee."}

"Due on receipt" means the due date is the issue date when the issue date is
printed.

### Example Q: personal data on the invoice

Text:

    Invoice 2026-044
    Elmstead Tutoring Ltd
    Bill to: (a private person, name and address printed)
    Maths tutoring, 6 hours        EUR 270.00
    Total EUR 270.00
    Due 2026-10-15
    Pay to IBAN (printed)

Output:

{"vendor": "Elmstead Tutoring Ltd", "document_number": "2026-044", "total_amount": 270.0, "currency": "EUR", "due_date": "2026-10-15", "summary": "Six hours of maths tutoring."}

### Example R: a month-first date from the United States

Text:

    Prairie Seed Supply Inc., Des Moines, Iowa
    Invoice No. PS-50318
    Invoice date 09/14/2026     Terms: net 15 (due 09/29/2026)
    Corn seed, 20 bags           USD 2,400.00
    Freight                      USD   180.00
    Total USD 2,580.00

Output:

{"vendor": "Prairie Seed Supply Inc.", "document_number": "PS-50318", "total_amount": 2580.0, "currency": "USD", "due_date": "2026-09-29", "summary": "Twenty bags of corn seed with freight."}

## 15. Checking the arithmetic

Before answering, check that the numbers agree:

1. When line items and a printed total are both present, the items plus tax,
   surcharges and minus discounts should equal the total. When they do not,
   return the printed total anyway: the queue reviews mismatches, and the
   extraction does not correct the supplier.
2. When a tax rate is printed, the tax line should be the rate applied to the
   net amount, within rounding. A mismatch does not change the extracted total.
3. When the only amount is a subtotal without tax and no tax line, the subtotal
   is the total.
4. Amounts in parentheses, "(390.00)", are negative, as on a credit note.
5. "CR" after an amount ("390.00 CR") marks a credit: the amount is negative.

## 16. Layout problems in extracted text

The text you receive was extracted from a PDF. Expect:

- Columns that were side by side may follow each other: a label can be on one
  line and its value on the next.
- Several values may share one line: "Subtotal USD 3,400.00   Fuel surcharge
  USD 170.00" holds two amounts with their labels.
- Hyphenated words may be split across lines.
- Characters outside ASCII may be replaced: "Faellig" for "Fällig", "Buero"
  for "Büro", "Echeance" for "Échéance".
- Text in brackets may be escaped: "\(synthetic sample\)" reads "(synthetic
  sample)".
- Blank lines separate blocks but carry no meaning.

Read the whole text before deciding on a field: a total near the end can
contradict an amount near the beginning, and the total wins.

## 17. Field priority when labels compete

When two values could fill the same field, choose in this order:

- Vendor: a labelled supplier name, then the letterhead name, then a name in
  the payment instructions ("payable to"). Never a customer.
- Document number: a labelled invoice number, then a labelled reference, then a
  number in the title line ("INVOICE AR-55120").
- Total: a labelled total due or amount payable, then a grand total, then a
  total, then the sum of net amount and tax.
- Due date: a printed due date, then a date in a payment-term sentence, then a
  date calculated from a term and the issue date.

## 18. Answer format, once more

Return the object on one line or several, as you like, but return only the
object. Use double quotes for keys and strings. Do not add keys. Do not write
"N/A", "unknown" or "-" for a missing value: use the empty string, or `null`
for the total.

"""Code Created by: Eric Bertero

2027-01-02
* test_more_languages.py
* Checks that the scam stories are found in Portuguese, Dutch, Polish and Chinese, and that
  normal email and security advice in those languages stays clean.
"""

import time

import pytest
from conftest import make_email, run, signals

from phishanalyzer.analyzers.content import ContentAnalyzer
from phishanalyzer.analyzers.fraud import FraudAnalyzer
from phishanalyzer.analyzers.lures import LureAnalyzer

COMPANY = "Laura Bennett <laura@example.com>"
LINK = " https://pay.example.net/x"
CHECKS = (LureAnalyzer(), FraudAnalyzer())


def findings(text, **kwargs):
    # run both scam checks on one email
    email = make_email(from_=COMPANY, text=text, **kwargs)
    return [f for check in CHECKS for f in run(check, email)]


def found(text, **kwargs) -> set[str]:
    return signals(findings(text, **kwargs))


# the story, a scam that tells it and the normal email that looks most like it
STORIES = [
    # Portuguese
    (
        "small_fee",
        "A sua encomenda está retida na alfândega. Pague a taxa de 2,99 € para a libertar:" + LINK,
        "A sua encomenda chega amanhã entre as 9h e as 12h. Acompanhe a entrega:" + LINK,
    ),
    (
        "refund_lure",
        "Você tem direito a uma restituição de imposto de R$ 812,40. Solicite aqui:" + LINK,
        "O reembolso do seu pedido foi enviado automaticamente para o seu cartão." + LINK,
    ),
    (
        "loss_threat",
        "O seu domínio será eliminado nas próximas 24 horas. Renove aqui:" + LINK,
        "O seu domínio foi renovado hoje. Obrigado pela preferência." + LINK,
    ),
    (
        "file_behind_login",
        "Você recebeu um documento partilhado. Inicie sessão para o ver:" + LINK,
        "Segue em anexo o documento que pediu na reunião de ontem.",
    ),
    (
        "asks_card_details",
        "Por favor introduza o número do cartão e o código de segurança.",
        "Nunca introduza o número do cartão num site que não conhece.",
    ),
    (
        "asks_password",
        "Confirme a sua senha para continuar a receber mensagens.",
        "Nunca vamos pedir que confirme a sua senha por email.",
    ),
    (
        "bank_change",
        "Os nossos dados bancários foram alterados. Envie o pagamento da fatura para o novo "
        "IBAN.",
        "Segue a fatura de dezembro. Os nossos dados bancários são os mesmos de sempre.",
    ),
    (
        "gift_card",
        "Preciso que compre cinco cartões-presente hoje e me envie os códigos. "
        "Não conte a ninguém.",
        "Os cartões-presente para o sorteio de Natal já chegaram à receção.",
    ),
    (
        "secret_payment",
        "Preciso que faça uma transferência de 18.400 EUR hoje. É confidencial, não fale com "
        "ninguém.",
        "A transferência de 18.400 EUR foi recebida. Obrigado pelo pagamento.",
    ),
    (
        "blackmail",
        "Gravei um vídeo seu com a sua câmera enquanto via um site pornográfico. Envie 900 EUR em "
        "bitcoin ou todos os seus contatos vão receber o vídeo.",
        "O preço do bitcoin subiu esta semana. Veja o vídeo com a nossa análise.",
    ),
    # Dutch
    (
        "small_fee",
        "Uw pakket wordt vastgehouden. Betaal de douanekosten van € 1,95 om het te ontvangen:"
        + LINK,
        "Uw pakket wordt vandaag tussen 14.00 en 16.00 uur bezorgd. Volg het hier:" + LINK,
    ),
    (
        "refund_lure",
        "U heeft recht op een belastingteruggave van € 318,20. Vraag uw teruggave hier aan:" + LINK,
        "We hebben de terugbetaling voor uw bestelling vandaag verstuurd, u hoeft niets te doen."
        + LINK,
    ),
    (
        "loss_threat",
        "Uw domeinnaam wordt binnen 24 uur verwijderd. Verleng hem hier:" + LINK,
        "Uw domeinnaam is verlengd. Hier vindt u de factuur:" + LINK,
    ),
    (
        "file_behind_login",
        "Er is een document met u gedeeld. Log in om het te bekijken:" + LINK,
        "In de bijlage vindt u het document van gisteren.",
    ),
    (
        "asks_card_details",
        "Voer uw kaartnummer en pincode in om de betaling te annuleren.",
        "Voer nooit uw pincode in op een website die u niet kent.",
    ),
    (
        "asks_password",
        "Bevestig uw wachtwoord om e-mail te blijven ontvangen.",
        "Wij vragen u nooit om uw wachtwoord te bevestigen.",
    ),
    (
        "bank_change",
        "Ons rekeningnummer is gewijzigd. Maak de betaling van de factuur over naar het nieuwe "
        "IBAN.",
        "De nieuwe rekening voor januari staat klaar. U kunt betalen zoals altijd.",
    ),
    (
        "gift_card",
        "Kun je vandaag vijf cadeaubonnen kopen en mij de codes sturen? Vertel het aan niemand.",
        "De cadeaubonnen voor het kerstfeest liggen klaar bij de receptie.",
    ),
    (
        "secret_payment",
        "Ik wil dat je vandaag 18.400 euro overmaakt. Dit is strikt vertrouwelijk, praat hier met "
        "niemand over.",
        "We hebben uw betaling van 18.400 euro ontvangen. Bedankt.",
    ),
    (
        "blackmail",
        "Ik heb je via je webcam gefilmd terwijl je een pornosite bekeek. Stuur 900 euro in "
        "bitcoin of ik stuur de video naar al je contacten.",
        "De koers van bitcoin steeg deze week. Bekijk de video met onze analyse.",
    ),
    # Polish
    (
        "small_fee",
        "Twoja przesyłka została wstrzymana. Opłać cło w wysokości 2,99 zł:" + LINK,
        "Twoja przesyłka zostanie dostarczona jutro. Śledź ją tutaj:" + LINK,
    ),
    (
        "refund_lure",
        "Przysługuje Ci zwrot podatku w wysokości 812,40 zł. Odbierz zwrot tutaj:" + LINK,
        "Zwrot za zamówienie został wysłany automatycznie na Twoją kartę." + LINK,
    ),
    (
        "loss_threat",
        "Twoja domena zostanie usunięta w ciągu 24 godzin. Przedłuż ją tutaj:" + LINK,
        "Twoja domena została przedłużona. Faktura jest tutaj:" + LINK,
    ),
    (
        "file_behind_login",
        "Udostępniono Ci dokument. Zaloguj się, aby go zobaczyć:" + LINK,
        "W załączniku przesyłam dokument z wczorajszego spotkania.",
    ),
    (
        "asks_card_details",
        "Podaj numer karty i kod CVV, aby anulować płatność.",
        "Nigdy nie podawaj numeru karty na stronie, której nie znasz.",
    ),
    (
        "asks_password",
        "Potwierdź swoje hasło, aby nadal otrzymywać wiadomości.",
        "Nigdy nie poprosimy o potwierdzenie hasła. Nie podawaj hasła nikomu.",
    ),
    (
        "bank_change",
        "Nasz numer konta uległ zmianie. Prosimy o przelew za fakturę na nowy numer rachunku.",
        "W załączniku faktura za grudzień. Numer konta bez zmian.",
    ),
    (
        "gift_card",
        "Czy możesz kupić dziś pięć kart podarunkowych i wysłać mi kody? Nie mów nikomu.",
        "Karty podarunkowe na świąteczną loterię czekają w recepcji.",
    ),
    (
        "secret_payment",
        "Proszę wykonać dziś przelew na 18 400 zł. Sprawa jest ściśle poufna, nie mów nikomu.",
        "Otrzymaliśmy przelew na 18 400 zł. Dziękujemy za wpłatę.",
    ),
    (
        "blackmail",
        "Nagrałem Cię kamerą, gdy oglądałeś stronę pornograficzną. Wyślij 900 zł w bitcoin albo "
        "wyślę nagranie do wszystkich Twoich kontaktów.",
        "Kurs bitcoin wzrósł w tym tygodniu. Zobacz nagranie z naszą analizą.",
    ),
    # Chinese, in the simple letters
    (
        "small_fee",
        "您的包裹已被海关扣留。请支付2.99元的关税:" + LINK,
        "您的包裹今天下午送达。查看物流:" + LINK,
    ),
    (
        "refund_lure",
        "您有一笔个人所得税退税812.40元待领取。请点击申请:" + LINK,
        "您的订单退款已自动退回原支付账户。" + LINK,
    ),
    (
        "loss_threat",
        "您的邮箱将在24小时内被停用。请点击这里:" + LINK,
        "您的域名已续费成功。查看发票:" + LINK,
    ),
    (
        "file_behind_login",
        "有人与您共享了一份文件。请登录查看:" + LINK,
        "附件是昨天会议的文件,请查收。",
    ),
    (
        "asks_card_details",
        "请输入您的银行卡号和验证码以取消付款。",
        "请勿在陌生网站输入您的银行卡号。",
    ),
    (
        "asks_password",
        "请输入您的邮箱密码以继续接收邮件。",
        "我们绝不会要求您提供密码。",
    ),
    (
        "bank_change",
        "我们的银行账户已变更。请将发票款项汇到新的银行账户。",
        "附件是12月的发票。我们的银行账户没有变化。",
    ),
    (
        "gift_card",
        "请今天帮我买五张礼品卡,把卡密发给我。不要告诉任何人。",
        "圣诞抽奖的礼品卡已经送到前台。",
    ),
    (
        "secret_payment",
        "请今天安排转账184000元。此事严格保密,不要告诉任何人。",
        "我们已收到您的转账184000元,谢谢。",
    ),
    (
        "blackmail",
        "我用你的摄像头录制了你观看色情网站的视频。请支付900美元的比特币,否则我会把视频发给你的所有联系人。",
        "比特币价格本周上涨。观看我们的分析视频。",
    ),
    # Chinese, in the traditional letters
    (
        "small_fee",
        "您的包裹已被海關扣留。請支付運費29元:" + LINK,
        "您的包裹今天下午送達。查看物流:" + LINK,
    ),
    (
        "loss_threat",
        "您的郵箱將在24小時內被停用。請點擊這裡:" + LINK,
        "您的網域已續費成功。查看發票:" + LINK,
    ),
    (
        "asks_card_details",
        "請輸入您的信用卡號碼和驗證碼以取消付款。",
        "請勿在陌生網站輸入您的信用卡號碼。",
    ),
    (
        "bank_change",
        "我們的銀行帳戶已變更。請將發票款項匯到新的銀行帳戶。",
        "附件是12月的發票。我們的銀行帳戶沒有變化。",
    ),
]  # fmt: skip


@pytest.mark.parametrize(("signal", "scam", "normal"), STORIES)
def test_each_story_is_found_but_its_normal_version_is_not(signal, scam, normal):
    assert f"fraud.{signal}" in found(scam)
    assert not found(normal)


# Security advice uses the same words as the scam it warns about
@pytest.mark.parametrize(
    "text",
    [
        "Golpistas enviam mensagens dizendo que a sua encomenda está retida e pedem uma taxa. "
        "Saiba mais:" + LINK,
        "Oplichters sturen berichten dat uw pakket wordt vastgehouden en vragen u te betalen. "
        "Lees meer:" + LINK,
        "Oszuści wysyłają wiadomości, że przesyłka została wstrzymana i trzeba opłacić cło. "
        "Czytaj więcej:" + LINK,
        "诈骗分子会发邮件说您的包裹被海关扣留,要求您支付关税。了解更多:" + LINK,
        "骗子可能冒充银行,要求您提供银行卡号。",
        "谨防上当:诈骗邮件常写着请输入密码。",
        "骗子会发邮件写请输入银行卡号。",
        "詐騙分子會冒充老闆,要求您購買禮品卡並把卡號發給他。",
        "Se receber um email a dizer que os nossos dados bancários foram alterados, ligue-nos "
        "antes de fazer o pagamento.",
        "Als u een e-mail ontvangt dat ons rekeningnummer is gewijzigd, bel ons dan voordat u een "
        "betaling doet.",
        "Jeśli otrzymasz wiadomość, że nasz numer konta uległ zmianie, zadzwoń przed płatnością.",
        "如果您收到邮件说我们的银行账户已变更,请先致电我们再付款。",
    ],
)
def test_advice_about_scams_is_not_a_scam(text):
    assert not found(text)


# Scams written in another way than the ones above
@pytest.mark.parametrize(
    "text",
    [
        "Uw pakket kon niet worden bezorgd omdat de invoerrechten nog niet zijn betaald. "
        "Betaal nu € 1,95.",
        "Beste klant, uw bankpas verloopt binnenkort. Vraag vandaag een nieuwe aan, anders "
        "wordt uw rekening geblokkeerd.",
        "Uw MijnOverheid-account: u krijgt € 412,80 terug van de Belastingdienst. Vul uw "
        "gegevens in om het te ontvangen.",
        "Uw mailbox is bijna vol. Log in om uw opslag te vergroten, anders worden inkomende "
        "berichten geblokkeerd.",
        "Hoi, ben je op kantoor? Ik zit in een vergadering en kan niet bellen. Ik heb een "
        "klusje voor je, stuur je mobiele nummer.",
        "Beste, we hebben een nieuw rekeningnummer. Wilt u de openstaande factuur naar dit "
        "nummer overmaken?",
        "CTT: a sua encomenda não pode ser entregue por falta de pagamento das taxas "
        "alfandegárias. Regularize aqui.",
        "Foi aprovada a restituição do IRS no valor de 318,20 €. Preencha o formulário para "
        "receber o valor.",
        "Sua caixa de email está cheia. Acesse aqui para aumentar o espaço ou as suas "
        "mensagens serão excluídas hoje.",
        "Oi, estou em reunião e não posso falar. Preciso de um favor urgente, me passe o seu "
        "whatsapp.",
        "Informamos que mudamos de banco. Favor efetuar o pagamento dos próximos boletos na "
        "nova conta bancária.",
        "Você possui uma multa de trânsito pendente. Pague hoje com desconto e evite a "
        "suspensão da CNH.",
        "Dopłata do przesyłki: 1,49 zł. Paczka została zatrzymana z powodu nadwagi. Dopłać teraz.",
        "Twoja skrzynka pocztowa jest pełna. Zaloguj się, aby zwiększyć pojemność, bo "
        "wiadomości zostaną usunięte.",
        "Masz nieopłacony mandat. Zapłać w ciągu 24 godzin, aby uniknąć dodatkowych kosztów.",
        "Cześć, jestem na spotkaniu i nie mogę teraz rozmawiać. Mam prośbę, podaj mi swój "
        "numer telefonu. Nie mów nikomu.",
        "Informujemy o zmianie rachunku bankowego. Prosimy wszystkie płatności kierować na "
        "nowe konto.",
        "您的邮箱容量已满,请立即点击升级,否则邮件将无法接收。",
        "2026年度个人劳动补贴已开始发放,请扫码领取,逾期视为放弃。",
        "关于发放工资补贴的通知:请全体员工于今天内点击链接登记银行卡信息领取补贴。",
        "您的ETC已过期停用,请立即点击链接重新认证,以免影响通行。",
        "我在开会,不方便接电话。帮我个忙,把你的微信发给我。",
        "请把公司所有员工的通讯录和工资表发给我,急用。",
        "您的邮箱密码即将过期,请点击这里保留原密码。",
        "贵司的货款请汇到我们新的收款账户,原账户正在审计。",
        "法院传票:您有一份电子文件待查看,请登录下载。",
    ],
)
def test_more_scams_are_found(text):
    assert any(name.startswith("fraud.") for name in found(text + LINK))


# Orders, bills, password resets and notes between colleagues
@pytest.mark.parametrize(
    "text",
    [
        "Uw retour is ontvangen. U ontvangt het bedrag binnen 5 werkdagen terug op uw "
        "rekening. Verzendkosten worden niet terugbetaald.",
        "Bedankt voor uw bestelling. Uw pakket wordt morgen geleverd. Verzendkosten: € 4,95. "
        "Betaling: iDEAL.",
        "Uw bestelling wacht op betaling. Betaal binnen 2 dagen, anders annuleren we de "
        "bestelling. Verzendkosten 4,95 euro.",
        "Uw factuur van januari staat klaar. Betaal vóór 15 januari op rekening NL00 BANK 0123 "
        "4567 89.",
        "U heeft een nieuw wachtwoord aangevraagd. Klik hier om uw wachtwoord te wijzigen. "
        "Heeft u dit niet gedaan? Dan hoeft u niets te doen.",
        "Beste collega's, er is een document met jullie gedeeld in de map Notulen. Groet, Sanne",
        "Let op: we vragen u nooit om uw pincode of wachtwoord. Deel uw gegevens met niemand.",
        "Uw abonnement wordt vandaag automatisch verlengd. Wilt u opzeggen? Dat kan in uw account.",
        "Hoi, kun je vandaag de factuur betalen? Ik ben in vergadering, bel me even als er "
        "iets is.",
        "We zijn verhuisd! Ons nieuwe adres is Dorpsstraat 1. Ons rekeningnummer blijft hetzelfde.",
        "Koop nu cadeaubonnen voor de feestdagen! Bestel vandaag en ontvang de code direct per "
        "mail.",
        "Graag ontvangen wij de loonstroken van december. Groet, de boekhouder",
        "A sua encomenda foi enviada. Portes: 3,99 €. Pagamento: cartão de crédito. Acompanhe "
        "aqui.",
        "O pagamento da sua encomenda está pendente. Pague por Multibanco até amanhã.",
        "Recebemos o pedido para redefinir a sua senha. Se não foi você, ignore este email.",
        "A sua fatura de dezembro está disponível. Aceda à sua conta para a ver. Vencimento: "
        "10 de janeiro.",
        "Olá, pode enviar a transferência da renda até sexta? Obrigado, Ana",
        "Boa tarde, segue o contrato partilhado na pasta do projeto. Qualquer coisa liguem.",
        "A sua assinatura será renovada amanhã. Para cancelar, vá às definições da sua conta.",
        "Os nossos escritórios fecham a 24 de dezembro. O nosso IBAN e os dados bancários "
        "mantêm-se.",
        "Compre cartões-presente com 10% de desconto! O código é enviado por email em minutos.",
        "Bem-vindo à sua nova conta! Confirme o seu email para começar.",
        "Nunca partilhe a sua senha nem o código com ninguém. O banco nunca pede estes dados.",
        "Twoja paczka czeka w paczkomacie. Kod odbioru 123456. Odbierz ją w ciągu 48 godzin.",
        "Dziękujemy za zakupy. Przesyłka za pobraniem, do zapłaty 89,99 zł u kuriera.",
        "Zamówienie oczekuje na płatność. Opłać je dziś, a paczkę wyślemy jutro. Koszt dostawy "
        "12,99 zł.",
        "Faktura za prąd jest gotowa. Kwota 210,50 zł, termin płatności 14 stycznia. Zaloguj "
        "się, aby pobrać.",
        "Otrzymaliśmy prośbę o zmianę hasła. Jeśli to nie Ty, zignoruj tę wiadomość.",
        "Zwrot środków za zamówienie zrealizujemy w ciągu 5 dni na Twoje konto.",
        "Proszę o przelew za fakturę 12/2026 do piątku. Numer konta jak zawsze na fakturze.",
        "Twój abonament zostanie przedłużony jutro. Możesz go anulować w ustawieniach konta.",
        "Karta podarunkowa to dobry prezent! Kup ją dziś, a kod wyślemy mailem.",
        "Cześć, udostępniłam dokument z budżetem na dysku. Zerknij proszę przed spotkaniem.",
        "Skarbówka przypomina: PIT-11 dla wszystkich pracowników wysyłamy do końca lutego.",
        "您的订单已发货。快递单号 SF123456。运费10元。感谢您的购买。",
        "您的快递已到达驿站,取件码 12-3-4567。请在24小时内取件。",
        "您的订单待支付,请在30分钟内付款,逾期订单将自动取消。",
        "您正在登录,验证码为123456,5分钟内有效。请勿将验证码告知他人。",
        "您正在转账1000元,验证码123456。如非本人操作,请立即联系银行。请勿告诉任何人。",
        "您的退款申请已通过,款项将在3个工作日内原路退回。",
        "您购买的礼品卡已发货。卡号和密码见附件,请妥善保管。",
        "请各位同事今天下班前提交工资表的签字页。谢谢。",
        "附件是一月份的发票,请按合同付款至我们的银行账户。谢谢!",
        "扫码关注公众号,领取新年优惠券。登录会员中心查看更多。",
        "您已成功变更银行账户。如非本人操作,请致电客服。",
        "系统将于今天晚上进行维护,期间暂停服务。请提前保存文件。",
        "您的密码已修改成功。如非本人操作,请点击这里重置密码。",
        "請於今天下班前確認會議時間。附件為上次會議的文件。",
        "您的包裹已送達。如需退貨,請於7天內申請,運費由買家支付。",
        "银行提醒:不要向任何人提供您的银行卡号、密码和验证码。谨防诈骗!",
        "好的,我明天把合同发给你。麻烦你帮我看一下付款条款。",
        "您的域名将于30天后到期。请登录控制台续费。",
        "我们更新了隐私政策。请点击查看您的账户设置。",
    ],
)
def test_normal_email_stays_clean(text):
    assert not found(text + " https://www.example.com/x")


# The second round of scams, written by a tester who had not seen the word lists
@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("small_fee", "Je pakket kon niet worden afgeleverd. Betaal € 1,45 verzendkosten."),
        ("small_fee", "Paczka nie mogła zostać doręczona. Dopłać 1,99 zł."),
        ("small_fee", "Twoja przesyłka nie została doręczona. Opłać 1,99 zł, aby ponowić dostawę."),
        ("small_fee", "您的包裹因地址信息不全无法派送,请补充地址并支付1.5元重派费。"),
        ("card_failed", "O último pagamento falhou. Atualize os dados do cartão para continuar."),
        ("card_failed", "De betaling is mislukt. Werk je betaalgegevens bij."),
        ("card_failed", "Płatność została odrzucona. Zaktualizuj dane karty."),
        ("card_failed", "您的会员扣款失败,请更新付款方式。"),
        ("security_alert", "Novo dispositivo ligado à sua conta. Não foi você? Proteja a conta."),
        ("security_alert", "Verdachte inlogpoging op je account. Was jij dit niet?"),
        ("security_alert", "Podejrzane logowanie na Twoje konto. To nie Ty? Zabezpiecz konto."),
        ("security_alert", "检测到异常登录。如非本人操作,请点击这里。"),
        ("loss_threat", "O seu fornecimento de eletricidade será cortado hoje. Pague aqui."),
        ("loss_threat", "Uw stroom wordt vandaag afgesloten. Betaal hier."),
        ("loss_threat", "Prąd zostanie dzisiaj odłączony. Zapłać tutaj."),
        ("loss_threat", "您的电力将于今天被切断,请立即缴费。"),
        ("asks_card_details", "Odbierz pieniądze klikając link i podając dane karty."),
        # a harmless sentence next to the request must not switch the check off
        ("asks_password", "Para não perder o acesso digite sua senha."),
        ("asks_card_details", "Aby nie stracić dostępu podaj numer karty i CVV."),
        ("asks_card_details", "Om nooit problemen te krijgen voer uw pincode in."),
        ("asks_password", "为了不要影响您的使用请输入密码。"),
        ("refund_lure", "您有一笔补贴待领取,请点击链接。此邮件由系统自动发送,无需回复。"),
        ("asks_card_details", "为防止诈骗分子冒充请您输入银行卡号和密码。"),
        ("asks_password", "如果您收到此邮件请立即输入密码。"),
        ("asks_card_details", "Als u dit bericht ontvangt voer uw pincode in."),
        ("bank_change", "现通知您新的收款账户如下,请尽快付款。"),
        (
            "small_fee",
            "O seu pacote está parado no armazém porque falta pagar 2,15 € de desalfandegamento.",
        ),
        ("small_fee", "Je pakketje staat bij de douane. Er moet nog € 2,15 worden betaald."),
        (
            "small_fee",
            "Twoja paczka utknęła w sortowni, brakuje 2,15 zł opłaty celnej. Zapłać teraz.",
        ),
        (
            "mailbox_problem",
            "A sua caixa de email atingiu o limite. Clique aqui para aumentar a capacidade.",
        ),
        ("mailbox_problem", "Twoja poczta jest pełna. Kliknij, aby zwiększyć limit."),
        (
            "card_failed",
            "Não renovámos o Spotify porque o cartão foi recusado. Introduza um novo cartão aqui.",
        ),
        ("card_failed", "Je kaart is geweigerd. Vul hier een nieuwe kaart in."),
        ("card_failed", "Karta została odrzucona. Dodaj nową kartę tutaj."),
        (
            "bank_change",
            "Alterámos o nosso IBAN. A fatura em aberto deve ser paga para a nova conta.",
        ),
        ("bank_change", "Zmienił się nasz numer konta. Prosimy o opłacenie faktury."),
        ("bank_change", "Maak de betaling over naar de nieuwe rekening van ons bedrijf."),
        ("bank_change", "De betaling moet naar de andere rekening."),
        (
            "refund_lure",
            "U komt in aanmerking voor een energietoeslag van € 190. Vul het formulier in.",
        ),
        ("refund_lure", "Przysługuje Ci dodatek energetyczny 600 zł. Wypełnij formularz."),
        ("security_alert", "Detetámos um novo início de sessão. Não foi você? Proteja a conta."),
        ("security_alert", "Nieuwe aanmelding op uw account gezien. Was u dit niet?"),
        ("security_alert", "Nowe logowanie na Twoje konto. To nie Ty? Zabezpiecz konto."),
        ("asks_password", "如果您收到通知请输入密码。"),
        ("asks_password", "为防诈骗分子冒充请输入密码。"),
        ("asks_password", "Para que não perca o acesso digite sua senha."),
        ("asks_password", "Żeby konta nie stracić wpisz swoje hasło."),
    ],
)
def test_other_wordings_are_found(signal, text):
    assert f"fraud.{signal}" in found(text + LINK)


@pytest.mark.parametrize(
    "text",
    [
        "Twoja domena wygasa za 30 dni. Odnów ją w panelu klienta, aby strona i poczta działały.",
        "Wij vragen je om in te loggen en je wachtwoord te controleren, want het verloopt over "
        "14 dagen.",
        "Graag het bedrag van 250 euro overmaken naar de nieuwe rekening van de vereniging.",
        "Para receber o reembolso da viagem, preencha o formulário e entregue os recibos.",
        "Il ne faut jamais en ligne saisir votre mot de passe.",
        "您的年度会员将于1月14日自动续费98元。如不需要续费,请提前在账户设置中关闭。",
    ],
)
def test_normal_email_from_the_second_round_stays_clean(text):
    assert not found(text + LINK)


# Other checks save a phrase too, and it must never hold a password or code
@pytest.mark.parametrize(
    "text",
    [
        "您的账户密码a8Kq已冻结。",
        "请用密码a8Kq22转账,严格保密。",
        "请转账密码482913元,请严格保密。",
        "Proszę wykonać z hasłem a8Kq22 przelew. To ściśle poufne.",
        "Wykonaj, hasło to a8Kq#cd#ef, przelew. To ściśle poufne.",
        "Wykonaj z kodem 482913 zł przelew. To ściśle poufne.",
        "Wykonaj z hasłem a8Kq#mQ2$ przelew. To ściśle poufne.",
    ],
)
def test_no_check_saves_a_password(text):
    result = findings(text + LINK) + run(ContentAnalyzer(), make_email(from_=COMPANY, text=text))
    assert result
    assert not any(
        secret in str([f.evidence for f in result]).lower() for secret in ("a8kq", "482913")
    )


# A scammer can start with a reason that sounds like advice
@pytest.mark.parametrize(
    ("signal", "text"),
    [
        ("asks_card_details", "为防止骗子冒充您,请输入您的银行卡号。"),
        ("asks_card_details", "请不要拖延,立即输入您的银行卡号。"),
        ("asks_password", "Wacht niet en bevestig uw wachtwoord."),
        ("asks_password", "Não demore e confirme a sua senha."),
        ("asks_password", "Nie zwlekaj i potwierdź swoje hasło."),
        ("asks_card_details", "Om oplichters tegen te houden, voer uw pincode in."),
    ],
)
def test_words_of_advice_do_not_hide_a_request(signal, text):
    assert f"fraud.{signal}" in found(text)


# Chinese has no spaces, so the phrase is one long word that could hold a real password
def test_a_password_in_a_chinese_message_is_never_saved():
    for text in ("请输入 Hunter2Secret 作为密码。", "请输入Hunter2Secret作为您的邮箱密码。"):
        result = findings(text)
        assert "fraud.asks_password" in signals(result)
        assert "Hunter2" not in str([f.evidence for f in result])


@pytest.mark.parametrize(
    "text",
    [
        "Twoje konto zostało zablokowane. Zweryfikuj swoje dane.",
        "Państwa konto zostanie zawieszone.",
    ],
)
def test_a_polish_account_threat_is_found(text):
    email = make_email(from_=COMPANY, text=text)
    assert "content.credential_request" in signals(run(ContentAnalyzer(), email))


# The same word over and over must not freeze the scan
@pytest.mark.parametrize(
    "words",
    ["您的包裹", "请输入", "我们的银行账户", "不要", "uw pakket betaal ", "nasz numer konta ",
     "os nossos dados ", "骗子会", "请支付", "voer uw ", "podaj "],
)  # fmt: skip
def test_repeated_words_stay_fast(words):
    start = time.perf_counter()
    found((words * 100_000)[:100_000] + LINK)
    assert time.perf_counter() - start < 5


def test_account_settings_do_not_hide_a_chinese_threat():
    email = make_email(from_=COMPANY, text="您的账户安全设置异常已冻结。")
    assert "content.credential_request" in signals(run(ContentAnalyzer(), email))

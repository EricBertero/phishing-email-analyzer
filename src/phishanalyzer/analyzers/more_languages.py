"""Code Created by: Eric Bertero

2027-01-02
* more_languages.py
* The words of the scam stories in Portuguese (pt), Dutch (nl), Polish (pl) and Chinese (zh).

This file is only words. lures.py, fraud.py and pretexts.py add each list to their own pattern
with the same name, so a story works the same way in every language.

Words are written without accents, because the text is cleaned up first. Chinese has no spaces
between words, so its patterns can't use \\b. They hold the simple and the traditional letters.
Every gap has a length limit, like in the other files.
"""

from __future__ import annotations

# the rest of the same sentence, for languages with spaces
_GAP = r"[^.?!\n]"
# the same for Chinese, where a comma often starts a new thought
_ZH = r"[^,.?!;\n]"

_ZH_ACCOUNT = "(?:账户|账号|帐户|帐号|账戶|帳戶|帳號|賬戶|賬號)"
_ZH_BANK = (
    f"(?:(?:银行|銀行|收款|对公|對公){_ZH_ACCOUNT}|开户行|開戶行"
    "|(?:银行|收款)信息|(?:銀行|收款)資訊)"
)
_ZH_CHANGED = "(?:变更|變更|更改|更换|更換|变动|變動)"
_ZH_TYPE_IN = (
    "(?:输入|輸入|填写|填寫|提供|提交|确认|確認|验证|驗證"
    "|核实|核實|回复|回覆|发送|發送|告诉我|告訴我"
    "|登记|登記)"
)
_PT_TYPE_IN = (
    r"(?:introdu\w+|insir\w+|inser\w+|inform[ea]r?|digit[ea]r?|confirm[ea]r?|forne[cs]\w+)"
)
_NL_TYPE_IN = r"(?:voer|vul|bevestig|geef|stuur|verstrek|typ|verifieer|controleer)"
_PL_TYPE_IN = (
    r"(?:podaj|podajac|wpisujac|podac|podajcie|wpisz|wpisac|wprowadz|wprowadzic|potwierdz"
    r"|potwierdzic|uzupelnij"
    r"|zweryfikuj|wyslij|przeslij)"
)
_NL_CARD = r"(?:kaartnummer|creditcard\w*|pincode|pinpas|cvv|cvc|kaartgegevens|tancode|bsn)"

MORE: dict[str, tuple[str, ...]] = {
    # -------------------------------------------------------------- parcels, tolls and fines
    "parcel": (
        r"\b(?:encomendas?|pacotes?|portagens?|pedagios?|multas?)\b",
        r"\b(?:pakket(?:je|ten|jes)?|zending|bezorging|levering|tolheffing|verkeersboete|boete)\b",
        r"\b(?:przesylk\w{1,3}|paczk\w{1,3}|dostaw\w{1,3}|mandat\w{0,3}"
        r"|oplat\w{1,3} za przejazd)\b",
        "包裹|快递|快遞|快件|通行费|通行費|罚单|罰單|违章|違規|高速公路",
    ),
    "parcel_only": (
        r"\b(?:encomendas?|pakket(?:je|ten|jes)?|zending|przesylk\w{1,3}|paczk\w{1,3})\b",
        "包裹|快递|快遞|快件",
    ),
    "fee": (
        r"\b(?:taxas?|\w*alfandega\w*|aduaneir\w+|portes|frete|impostos?)\b",
        r"\b(?:douane|douanekosten|invoerrechten|verzendkosten|inklaringskosten|administratiekosten"
        r"|openstaand\w*|boete|extra kosten|bijkomende kosten)\b",
        r"\b(?:c(?:lo|la|lem)|celn\w{1,3}|oplat\w{1,3}|doplat\w{1,3}|mandat\w{0,3})\b"
        r"|\b(?:o|do)plac(?:ic)? \d",
        "关税|關稅|运费|運費|手续费|手續費|清关|清關|罚款|罰款|欠费|欠費|通行费|通行費|税费|稅費"
        "|(?:重派|派送|配送|服务|服務|保管|处理|處理)(?:费|費)",
    ),
    "stuck": (
        r"\b(?:retid[ao]s?|pendentes?|suspens[ao]s?|parad[ao]s?|falta (?:pagar|liquidar)"
        r"|nao (?:foi|pode|pudemos)|sera devolvid[ao])\b",
        r"\b(?:vastgehouden|tegengehouden|in de wacht|onbetaalde?|staat bij de douane|aanmaning"
        r"|voorkomen"
        r"|niet (?:worden |kunnen worden )?(?:bezorgd|geleverd|afgeleverd)"
        r"|wordt (?:geretourneerd|teruggestuurd))\b",
        r"\b(?:wstrzyman\w+|zatrzyman\w+|nieoplacon\w+|uniknac|utknel\w+|brakuje|zalegl\w+"
        r"|oczekuje na (?:oplat|doplat|platnosc)\w*"
        r"|nie (?:moze|mogla|zostala|udalo sie) (?:\w+ )?(?:dostarcz|dorecz)\w+)\b",
        "扣留|滞留|滯留|无法(?:派送|投递|配送|送达)|無法(?:派送|投遞|配送|送達)|未(?:支付|缴|繳|付)"
        "|逾期|将(?:被)?退回|將(?:被)?退回|欠费|欠費|派送失败|派送失敗|以免|避免",
    ),
    "pay": (
        r"\b(?:pague|pagar|pagamento|regulariz\w+)\b",
        r"\b(?:betaal|betaalt|betalen|betaling|voldoen)\b",
        r"\b(?:oplac\w*|zaplac\w*|doplac\w*|uiszcz\w*|uisc\w*|platnosc\w*)\b",
        "支付|缴纳|繳納|付款|缴费|繳費|补缴|補繳",
    ),
    # -------------------------------------------------------------- refunds
    "refund": (
        r"\brestituicao\b|\b(?:subsidio|apoio)\b[^.?!\n]{0,40}\b(?:por levantar|disponivel)\b",
        r"\b(?:in aanmerking voor een|energietoeslag|przysluguje ci (?:dodatek|zwrot|doplata))\b",
        r"\b(?:\w*teruggave|terugbetaling)\b",
        r"\bzwrot\w{0,3} (?:podatku|nadplaty|srodkow|pieniedzy|kosztow)\b",
        r"\b(?:krijgt|ontvangt)\b[^.?!\n]{0,40}\bterug van de belastingdienst\b",
        # the subsidy scam, a very common one in China
        f"(?:补贴|補貼|津贴|津貼|补助|補助){_ZH}{{0,10}}(?:发放|發放|领取|領取|申领|申領)",
        f"退(?:税|稅|款){_ZH}{{0,20}}(?:待|可|未|等待)(?:领取|領取|申领|申領)",
        f"(?:有|获得|獲得|符合|享受){_ZH}{{0,20}}(?:退税|退稅|退款|补贴|補貼|津贴|津貼)",
    ),
    "by_itself": (
        r"\b(?:nao (?:precisa|e necessario)|hoef(?:t)? (?:verder )?niets|niets te doen"
        r"|automatycznie|nie musisz)\b",
        rf"\b(?:terugbetaling|zwrot)\b{_GAP}{{0,30}}\b(?:verwerkt|verstuurd|wyslany"
        rf"|zrealizowany)\b",
        # not "this is an automatic email" or "no need to reply", which is under every message
        "(?:自动|自動|原路)(?:退|返|到账|到帳|入账|入帳)|(?:无需|無需)(?:任何|您)?(?:操作|申请"
        "|申請|办理|辦理)",
    ),
    "claim": (
        r"\bpreench\w+\b[^.?!\n]{0,40}\bdados bancarios\b",
        r"\b(?:resgat\w+|receber (?:o valor|o seu|a sua|seu|sua))\b",
        rf"\bvraag\b{_GAP}{{0,40}}\baan\b|\b(?:ontvang|aanvragen|aan te vragen|invullen|vul)\b",
        r"\b(?:odbierz|odebrac|wypelnij|zloz wniosek|uzyskac|otrzymac)\b",
        "领取|領取|申领|申領|(?:点击|點擊|立即|马上|馬上|请|請)[^,.!?\n]{0,4}(?:申请|申請|填写"
        "|填寫)",
    ),
    # -------------------------------------------------------------- blackmail
    "crypto": ("比特币|比特幣|泰达币|泰達幣|以太坊|虚拟货币|虛擬貨幣|加密货币|加密貨幣",),
    "blackmail": (
        r"\bik heb (?:je|u) (?:\w+ ){0,4}(?:gefilmd|opgenomen)\b",
        r"\bnagral\w{0,2} (?:cie|ciebie)\b|\bgravei (?:voce|um video seu)\b",
        f"(?:录制|錄製|录下|錄下|拍下|拍摄|拍攝)了?{_ZH}{{0,4}}(?:你|您)",
    ),
    "threat_camera": (r"\b(?:kamer\w{1,3}|aparat\w{0,3})\b", "摄像头|攝像頭|麦克风|麥克風|鏡頭"),
    "threat_video": (
        r"\b(?:gravei|gravacao|gefilmd|opgenomen|opname[ns]?|nagral\w*|nagrani\w+|film\w{0,3})\b",
        "录制|錄製|录像|錄影|视频|視頻|影片|截图|截圖",
    ),
    "threat_adult": (r"\b(?:porno\w*|erotycz\w+|adultos?)\b", "色情|成人网站|成人網站|不雅|裸"),
    "threat_contacts": (
        r"\b(?:seus|teus) (?:contatos|contactos|amigos|colegas)\b",
        r"\b(?:je|uw|jouw) (?:contacten|vrienden|familie|collega's|klanten)\b",
        r"\b(?:twoi\w+|twoj\w*) (?:kontakt\w*|znajom\w+|rodzin\w+|klient\w+)\b",
        "(?:你|您)的?(?:所有|全部)?(?:联系人|聯絡人|通讯录|通訊錄|亲友|親友|朋友|家人|同事)",
    ),
    "threat_hacked": (
        r"\b(?:hackeei|invadi|gehackt|zhakowal\w*|wirus\w*|oprogramowanie szpiegujace)\b",
        "木马|木馬|(?:入侵|控制)了?(?:你|您)",
    ),
    "threat_leak": (
        r"\b(?:divulg\w+|openbaar maken|opublikuj\w+|ujawni\w+)\b",
        f"(?:泄露|洩露|公开|公開|曝光){_ZH}{{0,6}}(?:你|您|视频|視頻|影片|数据|資料)",
    ),
    # -------------------------------------------------------------- staff records
    "records": (
        r"\b(?:recibos? de (?:vencimento|salario)|holerites?|contracheques?"
        r"|folha de pagamentos?)\b",
        r"\b(?:loonstro(?:ok|ken)|loonlijst|salarisstro(?:ok|ken)|jaaropgave[ns]?)\b",
        r"\b(?:pask\w{1,3} (?:placow\w+|wynagrodzen)|list\w{0,3} plac|pit-?11)\b",
        "工资单|工資單|工资表|工資表|薪资单|薪資單|花名册|花名冊|员工(?:信息|资料|名单)"
        "|員工(?:資訊|資料|名單)|通讯录|通訊錄",
    ),
    "everyone": (
        r"\b(?:iedereen|wszystkich|calego)\b",
        "全体|全體|所有|全部|每个|每個|每位",
    ),
    "send_me": (
        r"\b(?:preciso d\w+|mande-me|me mande)\b",
        rf"\b(?:stuur (?:me|mij)|(?:wyslij|przeslij) mi|potrzebuje)\b"
        rf"|\bik heb\b{_GAP}{{0,40}}\bnodig\b",
        "(?:发|發|传|傳)(?:送)?(?:给|給)我|我需要",
    ),
    # -------------------------------------------------------------- asking for secrets
    "card_secret": (
        rf"\b{_PT_TYPE_IN}\b{_GAP}{{0,60}}\b(?:(?:numero|dados) d[eo] (?:seu )?cartao|cvv|cvc"
        r"|pin|cpf)\b",
        rf"\b{_NL_TYPE_IN}\b{_GAP}{{0,60}}\b{_NL_CARD}\b",
        rf"\b{_NL_CARD}\b{_GAP}{{0,20}}\b(?:in te (?:voeren|vullen)|te (?:bevestigen|controleren"
        r"|sturen))\b",
        rf"\b{_PL_TYPE_IN}\b{_GAP}{{0,60}}\b(?:(?:numer\w{{0,2}}|dane|danych) (?:\w+ )?karty|cvv"
        r"|cvc|pin|kod\w{0,2} blik|pesel)\b",
        f"{_ZH_TYPE_IN}{_ZH}{{0,20}}(?:(?:银行卡|信用卡|銀行卡|借记卡)(?:号码?|號碼?|信息|資訊"
        f"|資料)"
        "|卡号|卡號|身份证号|身份證號|身分證字號|(?:短信|手机|簡訊|手機|动态)(?:验证码|驗證碼"
        "|密码|口令)"
        "|支付密码|支付密碼|cvv)",
    ),
    "login_secret": (
        rf"\b{_PT_TYPE_IN}\b{_GAP}{{0,60}}\b(?:senha|palavra-?passe|credenciais)\b",
        rf"\b{_NL_TYPE_IN}\b{_GAP}{{0,60}}\b(?:wachtwoord|inloggegevens)\b",
        rf"\b(?:wachtwoord|inloggegevens)\b{_GAP}{{0,20}}\b(?:in te (?:voeren|vullen)"
        r"|te (?:bevestigen|sturen))\b",
        rf"\b{_PL_TYPE_IN}\b{_GAP}{{0,60}}\b(?:hasl[oa]|dane (?:do )?logowania)\b",
        # a new password is what every honest reset page asks for
        f"{_ZH_TYPE_IN}(?:(?!新){_ZH}){{0,20}}(?:密码|密碼|口令)",
    ),
    "mail_login": (
        r"\b(?:acess\w+|entr\w+|inici\w+ sessao|faca login) com (?:o |a )?(?:seu|sua)"
        r" (?:[\w-]+ ){0,2}(?:e-?mail|senha|palavra-?passe|microsoft|google)\b",
        r"\b(?:log|logt|meld|meldt|inloggen|aanmelden)\b[^.?!\n]{0,20}\bmet (?:uw|je) "
        r"(?:[\w-]+ ){0,2}(?:e-?mail[\w-]*|wachtwoord|microsoft[\w-]*|google[\w-]*)",
        r"\bzaloguj sie\b[^.?!\n]{0,20}\b(?:adresem|kontem|haslem) (?:\w+ )?(?:e-?mail|poczty"
        r"|firmow\w+|microsoft|google)\b",
        f"用(?:您|你)的{_ZH}{{0,8}}(?:邮箱|郵箱|電郵|微软|微軟|谷歌){_ZH}{{0,8}}登[录陆入錄陸]",
    ),
    # "never" and "don't" in front of a request. The words in between are limited in lures.py.
    "advice": (
        r"\b(?:(?<!om )nooit|nigdy|(?<!se )(?<!para )(?<!para que )nao"
        r"|(?<!jesli )(?<!jezeli )(?<!aby )(?<!zeby )nie) "
        # these end the advice, because what comes after them is the real request
        r"(?:(?!(?:en|maar|dus|i|oraz|a|ale|e|mas|und|vergeet|esqueca|zapomnij|zwlekaj|demore"
        r"|stracic|utracic|perder|perca)\b)"
        r"[\w']+ ){0,4}$",
        # the same in Chinese
        "(?<!为了)(?<!為了)(?:请勿|請勿|切勿|勿|不要|别|別|不会|不會|绝不|絕不|决不|決不|从不"
        "|從不|不得|无需|無需|禁止)"
        "(?:(?!并|並|而是|但|忘|犹豫|猶豫|担心|擔心|拖延|延误|延誤|迟疑|遲疑|着急|著急|紧张"
        "|緊張|影响|影響|错过|錯過)"
        f"{_ZH}){{0,16}}$",
    ),
    "advice_inside": (r"\b(?:nooit|nigdy|geen (?:pin\w*|wachtwoord\w*|kaart\w*))\b",),
    "scan": (r"\b(?:digitaliz\w+|zeskanuj|skanuj)\b", "扫描|掃描|扫码|掃碼"),
    "scan_for": (
        r"\b(?:salario|betalen|boete|salaris|terugbetaling|wynagrodzeni\w+|zaplacic|mandat"
        r"|podpis\w*)\b",
        "补贴|補貼|津贴|津貼|工资|工資|薪资|薪資|罚款|罰款|退税|退稅|社保|银行卡|銀行卡",
    ),
    # -------------------------------------------------------------- do it or lose it
    "thing": (
        r"\b(?:sua|seu|tua|teu) (?:[\w.-]+ ){0,2}(?:dominio|site|caixa|conta|servico|cartao"
        r"|assinatura|eletricidade|energia|fornecimento|acesso|beneficio)\b",
        r"\b(?:uw|je|jouw) (?:[\w.-]+ ){0,2}(?:domein(?:naam)?|website|mailbox|postvak|e-?mail\w*"
        r"|account|abonnement|rekening|bankpas|toegang|stroom|gas)\b",
        r"\b(?:twoj\w{0,2}|panstwa) (?:[\w.-]+ ){0,2}(?:domen\w|stron\w|skrzynk\w|konto|uslug\w"
        r"|karta|abonament|dostep)\b|\bprad\b",
        f"(?:您|你)的{_ZH}{{0,8}}(?:{_ZH_ACCOUNT}|邮箱|郵箱|电子邮件|電子郵件|域名|網域|网站"
        f"|網站|会员|會員|电力|電力|用电|用電|ETC)",
    ),
    "lose": (
        r"\b(?:sera|serao|ser) (?:\w+mente )?(?:excluid|encerrad|apagad|suspens|desativad|removid"
        r"|bloquead|cortad)\w*\b",
        r"\b(?:wordt|worden|zal)\b[^.?!\n]{0,40}\b(?:verwijderd|geblokkeerd|opgeschort|afgesloten"
        r"|beeindigd|gedeactiveerd|stopgezet|opgeheven)\b",
        r"\b(?:zostan\w+|bedzie) (?:\w+ ){0,2}(?:usuniet|zablokowan|zawieszon|zamkniet|wylaczon"
        r"|odlaczon"
        r"|dezaktywowan)\w+\b",
        f"(?:将|將|会被|會被|即将|即將){_ZH}{{0,14}}(?:停用|删除|刪除|关闭|關閉|冻结|凍結|暂停|暫停"
        "|注销|註銷|终止|終止|锁定|鎖定|切断|切斷)|已(?:过期|過期)?(?:停用|失效|禁用)",
    ),
    "deadline": (
        r"\b(?:hoje|amanha|imediatamente|vandaag|onmiddellijk|dzis\w*|jutro|w ciagu \d+"
        r"|natychmiast\w*|do konca dnia)\b",
        "今天|今日|明天|明日|立即|立刻|(?<!\\d)\\d{1,3} ?(?:个|個)?(?:小时|小時|天|日"
        "|工作日)(?:内|內)",
    ),
    # -------------------------------------------------------------- files behind a login
    "hidden_file": (
        r"\b(?:documento|arquivo|ficheiro) (?:\w+ )?(?:partilhado|compartilhado)\b"
        r"|\b(?:partilhou|compartilhou)\b[^.?!\n]{0,30}\b(?:documento|arquivo|ficheiro)\b"
        r"|\b(?:mensagem|correio) de voz\b",
        r"\b(?:document|bestand|contract)\b[^.?!\n]{0,25}\bgedeeld\b|\bspraakbericht\b",
        r"\budostepni\w+\b[^.?!\n]{0,25}\b(?:dokument|plik)\w*\b|\bwiadomosc glosow\w+\b",
        f"(?:共享|分享){_ZH}{{0,10}}(?:文件|文档|文檔|檔案)|语音(?:留言|邮件)|語音(?:留言|郵件)"
        "|(?:文件|合同|合約)(?:正在)?(?:等待|待)(?:您)?(?:签署|簽署|签字|簽字|查看|签收|簽收)",
    ),
    "sign_in": (
        r"\b(?:inici\w+ sessao|fa(?:ca|zer) login|inloggen|aanmelden|zaloguj\w*|zalogowa\w+)\b",
        "登录|登陆|登入|登錄|登陸",
    ),
    # -------------------------------------------------------------- warnings about scams
    # what the scammer does and then the phrase, with nothing but the rest of the sentence between
    "reported": (
        r"\b(?<!evitar que )(?<!impedir que )(?:golpistas|burloes|criminosos"
        r"|fraudadores) (?:\w+ ){0,3}(?:enviam|pedem|dizem"
        r"|fingem|tentam|ligam|podem|alegam)\b",
        r"\b(?<!voorkomen dat )(?<!zodat )(?:oplichters|criminelen"
        r"|fraudeurs) (?:\w+ ){0,3}(?:sturen|vragen|zeggen|beweren|bellen"
        r"|proberen|mailen|doen alsof)\b",
        r"\b(?<!aby )(?<!zeby )(?:oszusci|przestepcy|cyberprzestepcy) (?:\w+ ){0,3}(?:wysylaja"
        r"|prosza|pisza|twierdza"
        r"|podszywaja|dzwonia|probuja|udaja)\b",
        r"\b(?:se|caso) (?:voce )?receber\b(?! est[ea]s?\b)",
        r"\b(?:als|wanneer|indien) (?:u|je)\b(?! (?:dit|deze)\b)[^.?!\n]{0,40}\b(?:ontvangt"
        r"|krijgt)\b",
        r"\b(?:jesli|jezeli|gdy) (?:\w+ )?(?:otrzymasz|dostaniesz|otrzymaja)\b(?! te\b)",
        # "to stop scammers, enter your card number" is no warning, so most commas end it
        "(?<!防)(?<!防止)(?<!防范)(?<!防範)(?<!避免)(?:骗子|騙子|诈骗(?:分子|者|邮件)"
        "|詐騙(?:分子|者"
        "|郵件)|不法分子|犯罪分子)"
        f"{_ZH}{{0,12}}(?:会|會|可能|常|声称|聲稱|冒充|要求|谎称|謊稱|让|讓)"
        "(?:[^,.?!;\n]|,(?= ?(?:并|並|要求|让|讓|称|稱|说|說|谎|謊|诱|誘))){0,60}"
        # a request that starts here is not part of the story, unless the scammer says it
        "(?:(?<!请)(?<!請)|(?<=[说說称稱写寫着著]请)|(?<=[说說称稱写寫着著]請))$",
        f"(?:如果|若|如)(?:您|你)?(?:收到|接到)(?!此|本|这|這)"
        f"{_ZH}{{0,15}}(?:说|說|称|稱|要求){_ZH}{{0,40}}$",
    ),
    # someone else's bank details: "your new account", "has not changed"
    "not_mine": (
        r"\b(?:uw|je|jouw|sua|seu|teu|tua|twoj\w{0,2}|panstwa|nao|niet|nie)"
        r" (?:(?:een|uma?|zostal\w?) )?$",
        r"(?<!通知)(?<!告知)(?:您|你)(?:的|已|已经|已經|成功){0,3}$|(?:没有|沒有|并未|並未|未)$",
    ),
    # -------------------------------------------------------------- bank details
    "bank_change": (
        r"\b(?:nossos|nossas|meus|os) (?:dados|coordenadas) bancari[oa]s (?:\w+ ){0,2}(?:mudaram"
        r"|alterad[oa]s|atualizad[oa]s)\b",
        r"\bnov[oa]s? (?:dados bancarios|conta bancaria|iban|chave pix)\b",
        r"\b(?:nossa|minha) nova conta\b(?! de (?:usuario|utilizador|cliente|e-?mail))",
        r"\b(?:alteramos|mudamos|atualizamos) (?:o nosso|os nossos|a nossa) (?:iban"
        r"|dados bancarios|conta)\b",
        r"\b(?:mudamos|trocamos) de (?:banco|conta)\b|\balteracao (?:de|dos|nos) (?:nossos )?dados "
        r"bancarios\b",
        r"\b(?:ons|onze|mijn) (?:rekeningnummer|bankrekening(?:nummer)?|bankgegevens|iban|rekening)"
        r" (?:is|zijn|werd) (?:\w+ ){0,2}(?:gewijzigd|veranderd|aangepast)\b",
        # a "nieuwe rekening" can also be a new bill, so that one needs "pay to"
        r"\bnieuwe? (?:iban|bankgegevens|rekeningnummer|bankrekening\w*)\b",
        r"\b(?:op|naar) (?:(?:het|onze|ons|mijn|een|deze) )?(?:nieuwe|andere) rekening\b",
        # "the new account of the club" is not ours
        r"\b(?:op|naar) de (?:nieuwe|andere) rekening\b(?! van (?:de|het|een)\b)",
        r"\b(?:van bank (?:veranderd|gewisseld)|overgestapt (?:naar|op) een (?:nieuwe|andere) "
        r"(?:bank|rekening))\b",
        r"\bnow(?:y|ego|ym|e) (?:numer\w{0,2} (?:konta|rachunku)|konto bankowe|rachunek bankowy"
        r"|iban|dane bankowe)\b",
        r"\b(?:nasz|moj|nasze) (?:numer (?:konta|rachunku)|konto bankowe|rachunek(?: bankowy)?"
        r"|dane bankowe) (?:\w+ ){0,3}(?:zmien\w+|zmianie)\b",
        r"\bzmian\w{1,2} (?:numeru (?:konta|rachunku)|rachunku bankowego|konta bankowego"
        r"|danych (?:bankowych|do przelewu))\b",
        r"\bzmienil sie nasz (?:numer (?:konta|rachunku)|rachunek)\b|\bna nowy rachunek\b",
        r"\bzmienilismy (?:bank|konto|rachunek|numer konta)\b",
        f"(?:我们|我們|本公司|我司|公司|我)的?{_ZH}{{0,6}}{_ZH_BANK}{_ZH}{{0,6}}"
        f"(?:已|有|发生|發生){_ZH}{{0,3}}{_ZH_CHANGED}",
        f"(?:新的?|另一个|另一個){_ZH_BANK}",
        f"{_ZH_CHANGED}了?{_ZH_BANK}",
    ),
    "money": (
        r"\b(?:pagamentos?|faturas?|salario|boletos?|pix)\b",
        r"\b(?:betaling\w*|betalen|factu(?:ur|ren)|salaris|overmak\w+|overschrijving\w*)\b",
        r"\b(?:platnosc\w*|faktur\w*|przelew\w*|wynagrodzeni\w*|wplat\w*)\b",
        "付款|支付|汇款|匯款|转账|轉賬|轉帳|汇到|匯到|发票|發票|货款|貨款|工资|工資|款项|款項",
    ),
    # -------------------------------------------------------------- gift cards
    "card": (
        r"\bcart(?:ao|oes)[- ](?:de )?(?:presente|oferta)\b|\bvales?[- ]presentes?\b",
        r"\bcadeau(?:bon|kaart)(?:nen|en)?\b",
        r"\b(?:kart\w{0,3}|bon\w{0,3}) (?:podarunkow|upominkow)\w{1,3}\b",
        "(?:礼品|禮品|购物|購物|点数|點數|充值|礼物|禮物|储值|儲值)卡",
    ),
    "buy": (
        r"\bcompr\w{1,6}\b[^.?!\n]{0,60}\b(?:cart(?:ao|oes)|vales?)\b",
        r"\bcadeau(?:bon|kaart)(?:nen|en)?\b[^.?!\n]{0,30}\b(?:kopen|halen|regelen)\b"
        r"|\bkoop\b[^.?!\n]{0,40}\bcadeau",
        r"\bkup\w{0,3}\b[^.?!\n]{0,60}\b(?:kart\w{0,3}|bon\w{0,3}) ",
        f"(?:买|買|购买|購買|采购|採購){_ZH}{{0,12}}卡",
    ),
    # the codes have to go to the sender, because shops also write about codes
    "codes": (
        r"\b(?:mij|me|ons) (?:\w+ ){0,3}codes?\b|\bcodes? (?:naar|aan) (?:mij|me)\b",
        r"\b(?:mi|nam) (?:\w+ ){0,3}kod\w{0,2}\b",
        r"\bme (?:envi|mand|pass)\w{1,3} (?:\w+ ){0,4}codigos?\b",
        f"(?:卡密|卡号|卡號|密码|密碼|兑换码|兌換碼|序号|序號|照片){_ZH}{{0,6}}(?:发|發|传|傳"
        f"|拍){_ZH}{{0,2}}"
        "(?:给|給)?我",
        f"(?:发|發|传|傳|拍)(?:给|給)我{_ZH}{{0,10}}(?:卡密|卡号|卡號|密码|密碼|兑换码|兌換碼"
        f"|序号|序號)",
    ),
    "pay_back": (
        r"\b(?:te|vou) reembols\w+\b|\b(?:betaal|stort) (?:het )?(?:je|u) (?:\w+ )?terug\b"
        r"|\b(?:zwroce|oddam) ci\b",
        "(?:我会|我會|回头|回頭){0,1}(?:报销|報銷|还给你|還給你|還你钱|还你钱|還你錢)",
    ),
    "direct_ask": (
        r"\b(?:preciso|podes?|poderias?|por favor|kun je|kunt u|zou je|graag|alsjeblieft"
        r"|potrzebuj\w+|czy mozesz|prosze)\b",
        "请|請|帮我|幫我|麻烦你|麻煩你|能否|可以帮|可以幫",
    ),
    # -------------------------------------------------------------- secret payments
    "payment_ask": (
        r"\b(?:fa[cz]\w*|efetu\w+)\b[^.?!\n]{0,40}\btransferencia\b",
        r"\b(?:overma(?:ak|akt|ken)|overboeken)\b|\bmaak\b[^.?!\n]{0,60}\bover\b(?! (?:te|het)\b)",
        r"\b(?:wykona\w{1,2}|zrob|zrobic|zlec|zlecic)\b[^.?!\n]{0,40}\bprzelew\w{0,2}\b",
        # a bank also writes "you are sending", so this has to be a request
        f"(?:请|請|帮我|幫我|麻烦|麻煩|需要(?:你|您)|立即|马上|馬上|尽快|盡快){_ZH}{{0,14}}"
        "(?:转账|轉賬|轉帳|汇款|匯款|打款|付款)",
    ),
    "secrecy": (
        r"\bnao (?:fale|conte|comente|diga)\b[^.?!\n]{0,20}\bninguem\b"
        r"|\b(?:estritamente|absolutamente) confidencial\b|\bso entre nos\b",
        r"\b(?:met|aan|tegen) niemand\b|\bstrikt vertrouwelijk\b|\bonder ons\b",
        r"\bnie mow\w* (?:\w+ )?nikomu\b|\bscisle poufn\w+\b|\bmiedzy nami\b|\bw tajemnicy\b",
        "(?:不要|别|別|勿)(?:把|将|將)?(?:此事|这件事|這件事|这事)?(?:告诉|告訴|告知|透露给"
        "|透露給|跟|和)"
        "(?:任何人|别人|別人|其他人|同事)|严格保密|嚴格保密|务必保密|務必保密",
    ),
    "no_calls": (
        r"\bnao posso (?:falar|atender|ligar)\b",
        r"\bkan (?:\w+ )?niet (?:bellen|praten|telefoneren|opnemen)\b|\balleen per (?:e-?)?mail\b",
        r"\bnie moge (?:\w+ ){0,3}(?:rozmawiac|odebrac|odbierac|dzwonic)\b",
        "(?:不方便|无法|無法|不能|没法)(?:接听?|接聽?|打|通)?(?:电话|電話|通话|通話)|(?:不要|别"
        "|別)(?:给我|給我)?打电话",
    ),
    "asks_number": (
        r"\b(?:envi|mand|pass)\w{1,3}\b[^.?!\n]{0,20}\b(?:seu|teu) (?:numero|whatsapp|telemovel"
        r"|celular)\b",
        r"\b(?:stuur|geef|app)\b[^.?!\n]{0,25}\b(?:je|uw|jouw) (?:\w+ )?(?:telefoon)?nummer\b",
        r"\b(?:podaj|wyslij|przeslij)\b[^.?!\n]{0,20}\bnumer (?:telefonu|komorki)\b",
        f"(?:把|将|將|发|發|告诉|告訴){_ZH}{{0,6}}(?:你|您)的(?:手机号|手機號|电话|電話|微信)",
    ),
    "favour": (
        r"\bum favor\b|\buma tarefa\b",
        r"\b(?:iets voor (?:me|mij) doen|een (?:gunst|klusje|taak) voor (?:je|u))\b",
        r"\b(?:przysluge|zadanie dla (?:ciebie|pana|pani))\b",
        "帮(?:我|个)?(?:一?个)?忙|幫(?:我|個)?(?:一?個)?忙|有(?:个|個|一件|件)(?:急事|任务|任務)",
    ),
    # No Chinese here. Every Chinese newsletter has a code for WeChat, so a code next to the word
    # for "log in" says nothing.
    "login": (
        r"\b(?:senha|palavra-?passe|wachtwoord|inloggen|hasl[oa]|zaloguj)\b",
        r"\b(?:sua conta|uw account|twoje konto)\b",
    ),
    "or_else": (
        r"\b(?:caso contrario|se nao)\b[^.?!\n]{0,80}\b(?:suspens|bloque|cancel|encerr|exclu)",
        r"\b(?:anders|zo niet|als u niet)\b[^.?!\n]{0,80}\b(?:geblokk|verwijder|gesloten"
        r"|opgeschort)",
        r"\b(?:w przeciwnym razie|jesli nie)\b[^.?!\n]{0,80}\b(?:zablok|usuni|zawiesz|zamkni)",
        f"(?:否则|否則|逾期){_ZH}{{0,20}}(?:停用|删除|刪除|关闭|關閉|冻结|凍結|暂停|暫停|注销"
        f"|註銷)",
    ),
    # -------------------------------------------------------------- mailbox trouble
    "mailbox": (
        r"\b(?:postvak|skrzynk\w{1,2}|poczt\w{1,2}|caixa de e-?mail"
        r"|hasl[oa]|palavra-?passe)\b",
        "邮箱|郵箱|(?:您|你)的(?:密码|密碼)",
    ),
    "mailbox_trouble": (
        r"\b(?:hasl[oa]|skrzynk\w{1,2})\b[^.?!\n]{0,30}\bwygas\w+\b",
        r"\b(?:esta (?:quase )?cheia|atingiu o limite|ja nao recebe"
        r"|mensagens (?:\w+ )?(?:retidas|bloqueadas|pendentes))\b",
        r"\b(?:(?:is|zit) (?:bijna |helemaal )?vol|verlopen|berichten (?:\w+ )?(?:vastgehouden"
        r"|geblokkeerd))\b",
        r"\b(?:jest (?:prawie )?pelna|wiadomosci (?:\w+ )?(?:wstrzymane"
        r"|zablokowane))\b",
        f"(?:容量|空间|空間)(?:已|即将|即將|将|將)?(?:满|滿|不足)|(?:密码"
        f"|密碼){_ZH}{{0,6}}(?:过期|過期|到期)"
        "|邮件(?:已?被)?(?:拦截|暂存|隔离)|郵件(?:已?被)?(?:攔截|暫存|隔離)",
    ),
    "fix_it": (
        r"\b(?:acess\w+|atualiz\w+|valid\w+|aument\w+|bevestig|log|kliknij|zaloguj|potwierdz"
        r"|zaktualizuj|odnow|zwieksz)\b",
        "点击|點擊|登录|登陆|登入|登錄|验证|驗證|更新|升级|升級|扩容|擴容",
    ),
    # -------------------------------------------------------------- cards and warnings
    "card_failed": (
        r"\b(?:pagamento|cartao|cobranca) (?:\w+ ){0,3}(?:falhou|recusad[oa]|expirou"
        r"|expirad[oa])\b",
        r"\b(?:betaling|incasso|creditcard|kaart) (?:\w+ ){0,3}(?:mislukt|geweigerd|afgewezen"
        r"|verlopen)\b",
        r"\b(?:platnosc|karta) (?:\w+ ){0,3}(?:nie powiodla|odrzucon[ay]|nieudana|wygasla)\b",
        f"(?:付款|支付|扣款|信用卡|续费|續費){_ZH}{{0,6}}(?:失败|失敗|被拒|已过期|已過期)",
    ),
    "new_card": (
        r"\batualiz\w+\b|\bwerk\b[^.?!\n]{0,40}\bbij\b|\b(?:bijwerken|wijzig|zaktualizuj|zmien)\b"
        r"|\b(?:novo cartao|nieuwe kaart|now[ae] karte)\b",
        "更新|更换|更換|重新(?:支付|付款|绑定|綁定)",
    ),
    "warned": (
        r"\bnovo (?:inicio de sessao|dispositivo|beneficiario)\b"
        r"|\b(?:acesso|login|inicio de sessao) (?:suspeito|incomum|nao reconhecido)\b",
        r"\b(?:nieuw apparaat|nieuwe aanmelding|nieuwe begunstigde)\b"
        r"|\b(?:verdachte|ongebruikelijke|onbekende) (?:inlogpoging|aanmelding|activiteit|login)\b",
        r"\b(?:nowe urzadzenie|nowe logowanie|logowanie z nowego|nowego urzadzenia|nowy odbiorca)\b"
        r"|\b(?:podejrzan\w+|nietypow\w+) (?:logowani\w+|aktywnosc\w*)\b",
        "(?:异常|異常|可疑|陌生|新)(?:登录|登陆|登入|登錄|设备|設備)",
    ),
    "undo": (
        r"\bnao foi voce\b|\bproteja\b",
        r"\bwas (?:u|jij) dit niet\b|\bniet door (?:u|jou)\b|\b(?:beveilig|blokkeer)\b",
        r"\bto nie (?:ty|pan|pani)\b|\b(?:zabezpiecz|zablokuj)\b",
        "非本人|不是(?:您|你)本人|(?:保护|保護|冻结|凍結)(?:您的|你的)?" + _ZH_ACCOUNT,
    ),
}

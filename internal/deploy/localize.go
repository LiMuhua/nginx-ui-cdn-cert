package deploy

import (
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/target"
)

// detailMessages holds the plugin-authored InvalidConfig details that the host
// surfaces as error 55204. Only these fixed details are localized; provider,
// network and other dynamic messages pass through unchanged.
type detailMessages struct {
	requiredDomains string
	// sanUncovered and sanWildcardUncovered carry the one-based entry and the
	// total as two %d verbs, in that order.
	sanUncovered         string
	sanWildcardUncovered string
}

// englishDetailMessages is the source catalog and the fallback for every
// empty, unknown or unsupported locale. The text matches the historical
// English detail byte for byte.
var englishDetailMessages = detailMessages{
	requiredDomains:      "at least one CDN domain is required",
	sanUncovered:         "The certificate does not cover CDN domain entry %d of %d. Add the exact hostname or a matching single-level wildcard to the certificate",
	sanWildcardUncovered: "The certificate does not cover CDN domain entry %d of %d. The certificate must contain the same wildcard name",
}

// detailCatalogs is keyed by the exact host locale code. There is no
// normalization: "zh-CN" is not "zh_CN" and falls back to English.
var detailCatalogs = map[string]detailMessages{
	"en": englishDetailMessages,
	"zh_CN": {
		requiredDomains:      "至少需要一个 CDN 域名",
		sanUncovered:         "证书不覆盖第 %d 个 CDN 域名（共 %d 个）。请将精确主机名或匹配的单级通配符添加到证书中",
		sanWildcardUncovered: "证书不覆盖第 %d 个 CDN 域名（共 %d 个）。证书必须包含相同的通配符名称",
	},
	"zh_TW": {
		requiredDomains:      "至少需要一個 CDN 網域",
		sanUncovered:         "憑證未涵蓋第 %d 個 CDN 網域（共 %d 個）。請將精確主機名稱或相符的單層萬用字元加入憑證中",
		sanWildcardUncovered: "憑證未涵蓋第 %d 個 CDN 網域（共 %d 個）。憑證必須包含相同的萬用字元名稱",
	},
	"fr_FR": {
		requiredDomains:      "Au moins un domaine CDN est requis",
		sanUncovered:         "Le certificat ne couvre pas l'entrée de domaine CDN %d sur %d. Ajoutez le nom d'hôte exact ou un joker à un seul niveau correspondant au certificat",
		sanWildcardUncovered: "Le certificat ne couvre pas l'entrée de domaine CDN %d sur %d. Le certificat doit contenir le même nom générique",
	},
	"es": {
		requiredDomains:      "Se requiere al menos un dominio CDN",
		sanUncovered:         "El certificado no cubre la entrada de dominio CDN %d de %d. Añade el nombre de host exacto o un comodín de un solo nivel coincidente al certificado",
		sanWildcardUncovered: "El certificado no cubre la entrada de dominio CDN %d de %d. El certificado debe contener el mismo nombre comodín",
	},
	"de_DE": {
		requiredDomains:      "Mindestens eine CDN-Domain ist erforderlich",
		sanUncovered:         "Das Zertifikat deckt den CDN-Domain-Eintrag %d von %d nicht ab. Fügen Sie den exakten Hostnamen oder einen passenden einstufigen Platzhalter zum Zertifikat hinzu",
		sanWildcardUncovered: "Das Zertifikat deckt den CDN-Domain-Eintrag %d von %d nicht ab. Das Zertifikat muss denselben Platzhalternamen enthalten",
	},
	"ru_RU": {
		requiredDomains:      "Требуется хотя бы один домен CDN",
		sanUncovered:         "Сертификат не покрывает запись домена CDN %d из %d. Добавьте в сертификат точное имя хоста или подходящую одноуровневую маску",
		sanWildcardUncovered: "Сертификат не покрывает запись домена CDN %d из %d. Сертификат должен содержать то же имя с маской",
	},
	"vi_VN": {
		requiredDomains:      "Cần có ít nhất một tên miền CDN",
		sanUncovered:         "Chứng chỉ không bao phủ mục tên miền CDN thứ %d trong tổng số %d. Hãy thêm tên máy chủ chính xác hoặc ký tự đại diện một cấp phù hợp vào chứng chỉ",
		sanWildcardUncovered: "Chứng chỉ không bao phủ mục tên miền CDN thứ %d trong tổng số %d. Chứng chỉ phải chứa cùng tên ký tự đại diện",
	},
	"ko_KR": {
		requiredDomains:      "CDN 도메인이 하나 이상 필요합니다",
		sanUncovered:         "인증서가 %d번째 CDN 도메인 항목(전체 %d개)을 포함하지 않습니다. 인증서에 정확한 호스트 이름 또는 일치하는 단일 수준 와일드카드를 추가하세요",
		sanWildcardUncovered: "인증서가 %d번째 CDN 도메인 항목(전체 %d개)을 포함하지 않습니다. 인증서에 동일한 와일드카드 이름이 있어야 합니다",
	},
	"tr_TR": {
		requiredDomains:      "En az bir CDN alan adı gereklidir",
		sanUncovered:         "Sertifika, %d/%d numaralı CDN alan adı girdisini kapsamıyor. Sertifikaya tam ana bilgisayar adını veya eşleşen tek düzeyli joker karakteri ekleyin",
		sanWildcardUncovered: "Sertifika, %d/%d numaralı CDN alan adı girdisini kapsamıyor. Sertifika aynı joker karakter adını içermelidir",
	},
	"ar": {
		requiredDomains:      "مطلوب نطاق CDN واحد على الأقل",
		sanUncovered:         "لا تغطي الشهادة إدخال نطاق CDN رقم %d من أصل %d. أضف إلى الشهادة اسم المضيف الدقيق أو حرف بدل مطابق من مستوى واحد",
		sanWildcardUncovered: "لا تغطي الشهادة إدخال نطاق CDN رقم %d من أصل %d. يجب أن تحتوي الشهادة على اسم حرف البدل نفسه",
	},
	"uk_UA": {
		requiredDomains:      "Потрібен принаймні один домен CDN",
		sanUncovered:         "Сертифікат не покриває запис домену CDN %d з %d. Додайте до сертифіката точне ім'я хоста або відповідну однорівневу маску",
		sanWildcardUncovered: "Сертифікат не покриває запис домену CDN %d з %d. Сертифікат повинен містити таке саме ім'я з маскою",
	},
	"ja_JP": {
		requiredDomains:      "CDN ドメインが少なくとも 1 つ必要です",
		sanUncovered:         "証明書は CDN ドメインの %d 番目（全 %d 件）のエントリをカバーしていません。証明書に正確なホスト名または一致する単一階層のワイルドカードを追加してください",
		sanWildcardUncovered: "証明書は CDN ドメインの %d 番目（全 %d 件）のエントリをカバーしていません。証明書には同じワイルドカード名が必要です",
	},
	"pt_PT": {
		requiredDomains:      "É necessário pelo menos um domínio CDN",
		sanUncovered:         "O certificado não cobre a entrada de domínio CDN %d de %d. Adicione o nome de anfitrião exato ou um curinga de um nível correspondente ao certificado",
		sanWildcardUncovered: "O certificado não cobre a entrada de domínio CDN %d de %d. O certificado tem de conter o mesmo nome curinga",
	},
	"it_IT": {
		requiredDomains:      "È richiesto almeno un dominio CDN",
		sanUncovered:         "Il certificato non copre la voce di dominio CDN %d di %d. Aggiungi al certificato il nome host esatto o un carattere jolly di un livello corrispondente",
		sanWildcardUncovered: "Il certificato non copre la voce di dominio CDN %d di %d. Il certificato deve contenere lo stesso nome con carattere jolly",
	},
}

// messagesForLocale returns the exact-match catalog, falling back to English
// for an empty, unknown or unsupported code.
func messagesForLocale(locale string) detailMessages {
	if messages, ok := detailCatalogs[locale]; ok {
		return messages
	}
	return englishDetailMessages
}

// localizeError rewrites only the two structured InvalidConfig classes this
// plugin localizes: a missing CDN domain entry and a certificate that does not
// cover a configured entry. Every other error passes through unchanged.
func localizeError(err error, locale string) error {
	var coverage *certificate.CoverageError
	if errors.As(err, &coverage) {
		messages := messagesForLocale(locale)
		detail := messages.sanUncovered
		if coverage.Wildcard {
			detail = messages.sanWildcardUncovered
		}
		return sdk.InvalidConfig(target.FieldCDNDomain,
			fmt.Sprintf(detail, coverage.Entry, coverage.Total))
	}

	var missing *target.MissingDomainsError
	if errors.As(err, &missing) {
		return sdk.InvalidConfig(target.FieldCDNDomain,
			messagesForLocale(locale).requiredDomains)
	}
	return err
}

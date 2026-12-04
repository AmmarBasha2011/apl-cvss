"""مولّد تلقائياً — مكتبة cvss لـ APL.

مكتبة cvss للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية cvss، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

CVSS_FUNCS = {
    "كفس_بارسير_بارس_كفس_فروم_نص": "cvss.parser.parse_cvss_from_text",
    "كفس_كفس_2_CVSS2": "cvss.cvss2.CVSS2",
    "كفس_كفس_2_CVSS2_أساس_سكور_يكواتيون": "cvss.cvss2.CVSS2.base_score_equation",
    "كفس_كفس_2_CVSS2_ادجوستيد_يمباكت_يكواتيون": "cvss.cvss2.CVSS2.adjusted_impact_equation",
    "كفس_كفس_2_CVSS2_اس_جسون": "cvss.cvss2.CVSS2.as_json",
    "كفس_كفس_2_CVSS2_بارس_فيكتور": "cvss.cvss2.CVSS2.parse_vector",
    "كفس_كفس_2_CVSS2_تشيك_مانداتوري": "cvss.cvss2.CVSS2.check_mandatory",
    "كفس_كفس_2_CVSS2_تيمبورال_سكور_يكواتيون": "cvss.cvss2.CVSS2.temporal_score_equation",
    "كفس_كفس_2_CVSS2_تيمبورال_فيكتور": "cvss.cvss2.CVSS2.temporal_vector",
    "كفس_كفس_2_CVSS2_جلب_قيمة": "cvss.cvss2.CVSS2.get_value",
    "كفس_كفس_2_CVSS2_جلب_قيمة_ديسكريبتيون": "cvss.cvss2.CVSS2.get_value_description",
    "كفس_كفس_2_CVSS2_ره_فيكتور": "cvss.cvss2.CVSS2.rh_vector",
    "كفس_كفس_2_CVSS2_سكوريس": "cvss.cvss2.CVSS2.scores",
    "كفس_كفس_2_CVSS2_سيفيريتيس": "cvss.cvss2.CVSS2.severities",
    "كفس_كفس_2_CVSS2_فروم_ره_فيكتور": "cvss.cvss2.CVSS2.from_rh_vector",
    "كفس_كفس_2_CVSS2_كلين_فيكتور": "cvss.cvss2.CVSS2.clean_vector",
    "كفس_كفس_2_CVSS2_كومبوت_أساس_سكور": "cvss.cvss2.CVSS2.compute_base_score",
    "كفس_كفس_2_CVSS2_كومبوت_تيمبورال_سكور": "cvss.cvss2.CVSS2.compute_temporal_score",
    "كفس_كفس_2_CVSS2_كومبوت_ينفيرونمينتال_سكور": "cvss.cvss2.CVSS2.compute_environmental_score",
    "كفس_كفس_2_CVSS2_يمباكت_يكواتيون": "cvss.cvss2.CVSS2.impact_equation",
    "كفس_كفس_2_CVSS2_ينفيرونمينتال_فيكتور": "cvss.cvss2.CVSS2.environmental_vector",
    "كفس_كفس_2_راوند_إلى_1_ديسيمال": "cvss.cvss2.round_to_1_decimal",
    "كفس_كفس_3_CVSS3": "cvss.cvss3.CVSS3",
    "كفس_كفس_3_CVSS3_أضف_ميسينج_وبتيونال": "cvss.cvss3.CVSS3.add_missing_optional",
    "كفس_كفس_3_CVSS3_اس_جسون": "cvss.cvss3.CVSS3.as_json",
    "كفس_كفس_3_CVSS3_بارس_فيكتور": "cvss.cvss3.CVSS3.parse_vector",
    "كفس_كفس_3_CVSS3_تشيك_مانداتوري": "cvss.cvss3.CVSS3.check_mandatory",
    "كفس_كفس_3_CVSS3_تيمبورال_فيكتور": "cvss.cvss3.CVSS3.temporal_vector",
    "كفس_كفس_3_CVSS3_جلب_قيمة": "cvss.cvss3.CVSS3.get_value",
    "كفس_كفس_3_CVSS3_جلب_قيمة_ديسكريبتيون": "cvss.cvss3.CVSS3.get_value_description",
    "كفس_كفس_3_CVSS3_ره_فيكتور": "cvss.cvss3.CVSS3.rh_vector",
    "كفس_كفس_3_CVSS3_سكوريس": "cvss.cvss3.CVSS3.scores",
    "كفس_كفس_3_CVSS3_سيفيريتيس": "cvss.cvss3.CVSS3.severities",
    "كفس_كفس_3_CVSS3_فروم_ره_فيكتور": "cvss.cvss3.CVSS3.from_rh_vector",
    "كفس_كفس_3_CVSS3_كلين_فيكتور": "cvss.cvss3.CVSS3.clean_vector",
    "كفس_كفس_3_CVSS3_كومبوت_أساس_سكور": "cvss.cvss3.CVSS3.compute_base_score",
    "كفس_كفس_3_CVSS3_كومبوت_تيمبورال_سكور": "cvss.cvss3.CVSS3.compute_temporal_score",
    "كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك": "cvss.cvss3.CVSS3.compute_modified_esc",
    "كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_2": "cvss.cvss3.CVSS3.compute_modified_isc",
    "كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_30": "cvss.cvss3.CVSS3.compute_modified_isc_30",
    "كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_أساس": "cvss.cvss3.CVSS3.compute_modified_isc_base",
    "كفس_كفس_3_CVSS3_كومبوت_يسك": "cvss.cvss3.CVSS3.compute_esc",
    "كفس_كفس_3_CVSS3_كومبوت_يسك_2": "cvss.cvss3.CVSS3.compute_isc",
    "كفس_كفس_3_CVSS3_كومبوت_يسك_أساس": "cvss.cvss3.CVSS3.compute_isc_base",
    "كفس_كفس_3_CVSS3_كومبوت_ينفيرونمينتال_سكور": "cvss.cvss3.CVSS3.compute_environmental_score",
    "كفس_كفس_3_CVSS3_هاندل_سكوب": "cvss.cvss3.CVSS3.handle_scope",
    "كفس_كفس_3_CVSS3_ينفيرونمينتال_فيكتور": "cvss.cvss3.CVSS3.environmental_vector",
    "كفس_كفس_3_راوند_وب": "cvss.cvss3.round_up",
    "كفس_كفس_4_CVSS4": "cvss.cvss4.CVSS4",
    "كفس_كفس_4_CVSS4_أضف_ميسينج_وبتيونال": "cvss.cvss4.CVSS4.add_missing_optional",
    "كفس_كفس_4_CVSS4_اس_جسون": "cvss.cvss4.CVSS4.as_json",
    "كفس_كفس_4_CVSS4_بارس_فيكتور": "cvss.cvss4.CVSS4.parse_vector",
    "كفس_كفس_4_CVSS4_تشيك_مانداتوري": "cvss.cvss4.CVSS4.check_mandatory",
    "كفس_كفس_4_CVSS4_جلب_قيمة_ديسكريبتيون": "cvss.cvss4.CVSS4.get_value_description",
    "كفس_كفس_4_CVSS4_جلب_يق_ماكسيس": "cvss.cvss4.CVSS4.get_eq_maxes",
    "كفس_كفس_4_CVSS4_ره_فيكتور": "cvss.cvss4.CVSS4.rh_vector",
    "كفس_كفس_4_CVSS4_سكوريس": "cvss.cvss4.CVSS4.scores",
    "كفس_كفس_4_CVSS4_سيفيريتيس": "cvss.cvss4.CVSS4.severities",
    "كفس_كفس_4_CVSS4_فروم_ره_فيكتور": "cvss.cvss4.CVSS4.from_rh_vector",
    "كفس_كفس_4_CVSS4_كلين_فيكتور": "cvss.cvss4.CVSS4.clean_vector",
    "كفس_كفس_4_CVSS4_كومبوت_أساس_سكور": "cvss.cvss4.CVSS4.compute_base_score",
    "كفس_كفس_4_CVSS4_كومبوت_سيفيريتي": "cvss.cvss4.CVSS4.compute_severity",
    "كفس_كفس_4_CVSS4_م": "cvss.cvss4.CVSS4.m",
    "كفس_كفس_4_CVSS4_ماكرو_فيكتور": "cvss.cvss4.CVSS4.macroVector",
    "كفس_كفس_4_CVSS4_يكستراكت_قيمة_متري": "cvss.cvss4.CVSS4.extract_value_metric",
    "كفس_كفس_4_فينال_راوندينج": "cvss.cvss4.final_rounding",
    "كفس_كفس_كالكولاتور_مين": "cvss.cvss_calculator.main",
    "كفس_يكسيبتيونس_CVSS_2_RH_سكور_دويس_نوت_طابق": "cvss.exceptions.CVSS2RHScoreDoesNotMatch",
    "كفس_يكسيبتيونس_CVSS_2_RH_مالفورميد_خطأ": "cvss.exceptions.CVSS2RHMalformedError",
    "كفس_يكسيبتيونس_CVSS_2_خطأ": "cvss.exceptions.CVSS2Error",
    "كفس_يكسيبتيونس_CVSS_2_مالفورميد_خطأ": "cvss.exceptions.CVSS2MalformedError",
    "كفس_يكسيبتيونس_CVSS_2_مانداتوري_خطأ": "cvss.exceptions.CVSS2MandatoryError",
    "كفس_يكسيبتيونس_CVSS_3_RH_سكور_دويس_نوت_طابق": "cvss.exceptions.CVSS3RHScoreDoesNotMatch",
    "كفس_يكسيبتيونس_CVSS_3_RH_مالفورميد_خطأ": "cvss.exceptions.CVSS3RHMalformedError",
    "كفس_يكسيبتيونس_CVSS_3_خطأ": "cvss.exceptions.CVSS3Error",
    "كفس_يكسيبتيونس_CVSS_3_مالفورميد_خطأ": "cvss.exceptions.CVSS3MalformedError",
    "كفس_يكسيبتيونس_CVSS_3_مانداتوري_خطأ": "cvss.exceptions.CVSS3MandatoryError",
    "كفس_يكسيبتيونس_CVSS_4_RH_سكور_دويس_نوت_طابق": "cvss.exceptions.CVSS4RHScoreDoesNotMatch",
    "كفس_يكسيبتيونس_CVSS_4_RH_مالفورميد_خطأ": "cvss.exceptions.CVSS4RHMalformedError",
    "كفس_يكسيبتيونس_CVSS_4_خطأ": "cvss.exceptions.CVSS4Error",
    "كفس_يكسيبتيونس_CVSS_4_مالفورميد_خطأ": "cvss.exceptions.CVSS4MalformedError",
    "كفس_يكسيبتيونس_CVSS_4_مانداتوري_خطأ": "cvss.exceptions.CVSS4MandatoryError",
    "كفس_يكسيبتيونس_CVSS_خطأ": "cvss.exceptions.CVSSError",
    "كفس_ينتيراكتيف_اسك_ينتيراكتيفيلي": "cvss.interactive.ask_interactively",
    "كفس_ينتيراكتيف_كولور": "cvss.interactive.color",
}

CVSS_CONSTS = {
    "كفس_كفس_2_ROUND_HALF_UP": "cvss.cvss2.ROUND_HALF_UP",
    "كفس_كفس_3_ROUND_سيلينج": "cvss.cvss3.ROUND_CEILING",
    "كفس_كفس_4_ROUND_HALF_UP": "cvss.cvss4.ROUND_HALF_UP",
    "كفس_كفس_4_يبسيلون": "cvss.cvss4.EPSILON",
    "كفس_كفس_كالكولاتور_PAD": "cvss.cvss_calculator.PAD",
    "كفس_كفس_كالكولاتور_افتراضي_فيرسيون": "cvss.cvss_calculator.DEFAULT_VERSION",
    "كفس_كونستانتس_4_يبسيلون": "cvss.constants4.EPSILON",
}

IMPORT_MODULES = ['cvss', 'cvss.constants4', 'cvss.cvss2', 'cvss.cvss3', 'cvss.cvss4', 'cvss.cvss_calculator', 'cvss.exceptions', 'cvss.interactive', 'cvss.parser']
IMPORT_CHECK = r"(?<![\w.])(?:cvss)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

CVSS_HELP = [
    "# cvss - مكتبة cvss للغة APL",
]

_CVSS_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _cvss_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in CVSS_CONSTS:
        return CVSS_CONSTS[word]
    if word in CVSS_FUNCS:
        return CVSS_FUNCS[word] + (open_paren or "")
    return match.group(0)


def CVSS_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _CVSS_TOKEN.sub(_cvss_replace, text)

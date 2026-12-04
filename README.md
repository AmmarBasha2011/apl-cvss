# مكتبة cvss للغة APL

مكتبة cvss للغة APL. كلمات عربية للغة APL تلف حزمة Python الحقيقية `cvss`.

## التثبيت

```
عمار مكتبة تحميل cvss
```

أو من داخل مشروعك:

```apl
استورد cvss
```

## الاستخدام

المكتبة بتلف حزمة Python اسمها `cvss`، فلازم تكون متسطبة:

```
pip install cvss
```

## الكلمات اللي بتضيفها

**92 عنصراً عربياً** (الدوال: 85، الثوابت: 7).

| الكلمة | تقابل في Python | النوع |
|---|---|---|
| `كفس_بارسير_بارس_كفس_فروم_نص` | `cvss.parser.parse_cvss_from_text` | دالة |
| `كفس_كفس_2_CVSS2` | `cvss.cvss2.CVSS2` | دالة |
| `كفس_كفس_2_CVSS2_أساس_سكور_يكواتيون` | `cvss.cvss2.CVSS2.base_score_equation` | دالة |
| `كفس_كفس_2_CVSS2_ادجوستيد_يمباكت_يكواتيون` | `cvss.cvss2.CVSS2.adjusted_impact_equation` | دالة |
| `كفس_كفس_2_CVSS2_اس_جسون` | `cvss.cvss2.CVSS2.as_json` | دالة |
| `كفس_كفس_2_CVSS2_بارس_فيكتور` | `cvss.cvss2.CVSS2.parse_vector` | دالة |
| `كفس_كفس_2_CVSS2_تشيك_مانداتوري` | `cvss.cvss2.CVSS2.check_mandatory` | دالة |
| `كفس_كفس_2_CVSS2_تيمبورال_سكور_يكواتيون` | `cvss.cvss2.CVSS2.temporal_score_equation` | دالة |
| `كفس_كفس_2_CVSS2_تيمبورال_فيكتور` | `cvss.cvss2.CVSS2.temporal_vector` | دالة |
| `كفس_كفس_2_CVSS2_جلب_قيمة` | `cvss.cvss2.CVSS2.get_value` | دالة |
| `كفس_كفس_2_CVSS2_جلب_قيمة_ديسكريبتيون` | `cvss.cvss2.CVSS2.get_value_description` | دالة |
| `كفس_كفس_2_CVSS2_ره_فيكتور` | `cvss.cvss2.CVSS2.rh_vector` | دالة |
| `كفس_كفس_2_CVSS2_سكوريس` | `cvss.cvss2.CVSS2.scores` | دالة |
| `كفس_كفس_2_CVSS2_سيفيريتيس` | `cvss.cvss2.CVSS2.severities` | دالة |
| `كفس_كفس_2_CVSS2_فروم_ره_فيكتور` | `cvss.cvss2.CVSS2.from_rh_vector` | دالة |
| `كفس_كفس_2_CVSS2_كلين_فيكتور` | `cvss.cvss2.CVSS2.clean_vector` | دالة |
| `كفس_كفس_2_CVSS2_كومبوت_أساس_سكور` | `cvss.cvss2.CVSS2.compute_base_score` | دالة |
| `كفس_كفس_2_CVSS2_كومبوت_تيمبورال_سكور` | `cvss.cvss2.CVSS2.compute_temporal_score` | دالة |
| `كفس_كفس_2_CVSS2_كومبوت_ينفيرونمينتال_سكور` | `cvss.cvss2.CVSS2.compute_environmental_score` | دالة |
| `كفس_كفس_2_CVSS2_يمباكت_يكواتيون` | `cvss.cvss2.CVSS2.impact_equation` | دالة |
| `كفس_كفس_2_CVSS2_ينفيرونمينتال_فيكتور` | `cvss.cvss2.CVSS2.environmental_vector` | دالة |
| `كفس_كفس_2_راوند_إلى_1_ديسيمال` | `cvss.cvss2.round_to_1_decimal` | دالة |
| `كفس_كفس_3_CVSS3` | `cvss.cvss3.CVSS3` | دالة |
| `كفس_كفس_3_CVSS3_أضف_ميسينج_وبتيونال` | `cvss.cvss3.CVSS3.add_missing_optional` | دالة |
| `كفس_كفس_3_CVSS3_اس_جسون` | `cvss.cvss3.CVSS3.as_json` | دالة |
| `كفس_كفس_3_CVSS3_بارس_فيكتور` | `cvss.cvss3.CVSS3.parse_vector` | دالة |
| `كفس_كفس_3_CVSS3_تشيك_مانداتوري` | `cvss.cvss3.CVSS3.check_mandatory` | دالة |
| `كفس_كفس_3_CVSS3_تيمبورال_فيكتور` | `cvss.cvss3.CVSS3.temporal_vector` | دالة |
| `كفس_كفس_3_CVSS3_جلب_قيمة` | `cvss.cvss3.CVSS3.get_value` | دالة |
| `كفس_كفس_3_CVSS3_جلب_قيمة_ديسكريبتيون` | `cvss.cvss3.CVSS3.get_value_description` | دالة |
| `كفس_كفس_3_CVSS3_ره_فيكتور` | `cvss.cvss3.CVSS3.rh_vector` | دالة |
| `كفس_كفس_3_CVSS3_سكوريس` | `cvss.cvss3.CVSS3.scores` | دالة |
| `كفس_كفس_3_CVSS3_سيفيريتيس` | `cvss.cvss3.CVSS3.severities` | دالة |
| `كفس_كفس_3_CVSS3_فروم_ره_فيكتور` | `cvss.cvss3.CVSS3.from_rh_vector` | دالة |
| `كفس_كفس_3_CVSS3_كلين_فيكتور` | `cvss.cvss3.CVSS3.clean_vector` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_أساس_سكور` | `cvss.cvss3.CVSS3.compute_base_score` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_تيمبورال_سكور` | `cvss.cvss3.CVSS3.compute_temporal_score` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك` | `cvss.cvss3.CVSS3.compute_modified_esc` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_2` | `cvss.cvss3.CVSS3.compute_modified_isc` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_30` | `cvss.cvss3.CVSS3.compute_modified_isc_30` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_موديفيد_يسك_أساس` | `cvss.cvss3.CVSS3.compute_modified_isc_base` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_يسك` | `cvss.cvss3.CVSS3.compute_esc` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_يسك_2` | `cvss.cvss3.CVSS3.compute_isc` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_يسك_أساس` | `cvss.cvss3.CVSS3.compute_isc_base` | دالة |
| `كفس_كفس_3_CVSS3_كومبوت_ينفيرونمينتال_سكور` | `cvss.cvss3.CVSS3.compute_environmental_score` | دالة |
| `كفس_كفس_3_CVSS3_هاندل_سكوب` | `cvss.cvss3.CVSS3.handle_scope` | دالة |
| `كفس_كفس_3_CVSS3_ينفيرونمينتال_فيكتور` | `cvss.cvss3.CVSS3.environmental_vector` | دالة |
| `كفس_كفس_3_راوند_وب` | `cvss.cvss3.round_up` | دالة |
| `كفس_كفس_4_CVSS4` | `cvss.cvss4.CVSS4` | دالة |
| `كفس_كفس_4_CVSS4_أضف_ميسينج_وبتيونال` | `cvss.cvss4.CVSS4.add_missing_optional` | دالة |
| `كفس_كفس_4_CVSS4_اس_جسون` | `cvss.cvss4.CVSS4.as_json` | دالة |
| `كفس_كفس_4_CVSS4_بارس_فيكتور` | `cvss.cvss4.CVSS4.parse_vector` | دالة |
| `كفس_كفس_4_CVSS4_تشيك_مانداتوري` | `cvss.cvss4.CVSS4.check_mandatory` | دالة |
| `كفس_كفس_4_CVSS4_جلب_قيمة_ديسكريبتيون` | `cvss.cvss4.CVSS4.get_value_description` | دالة |
| `كفس_كفس_4_CVSS4_جلب_يق_ماكسيس` | `cvss.cvss4.CVSS4.get_eq_maxes` | دالة |
| `كفس_كفس_4_CVSS4_ره_فيكتور` | `cvss.cvss4.CVSS4.rh_vector` | دالة |
| `كفس_كفس_4_CVSS4_سكوريس` | `cvss.cvss4.CVSS4.scores` | دالة |
| `كفس_كفس_4_CVSS4_سيفيريتيس` | `cvss.cvss4.CVSS4.severities` | دالة |
| `كفس_كفس_4_CVSS4_فروم_ره_فيكتور` | `cvss.cvss4.CVSS4.from_rh_vector` | دالة |
| `كفس_كفس_4_CVSS4_كلين_فيكتور` | `cvss.cvss4.CVSS4.clean_vector` | دالة |
| `كفس_كفس_4_CVSS4_كومبوت_أساس_سكور` | `cvss.cvss4.CVSS4.compute_base_score` | دالة |
| `كفس_كفس_4_CVSS4_كومبوت_سيفيريتي` | `cvss.cvss4.CVSS4.compute_severity` | دالة |
| `كفس_كفس_4_CVSS4_م` | `cvss.cvss4.CVSS4.m` | دالة |
| `كفس_كفس_4_CVSS4_ماكرو_فيكتور` | `cvss.cvss4.CVSS4.macroVector` | دالة |
| `كفس_كفس_4_CVSS4_يكستراكت_قيمة_متري` | `cvss.cvss4.CVSS4.extract_value_metric` | دالة |
| `كفس_كفس_4_فينال_راوندينج` | `cvss.cvss4.final_rounding` | دالة |
| `كفس_كفس_كالكولاتور_مين` | `cvss.cvss_calculator.main` | دالة |
| `كفس_يكسيبتيونس_CVSS_2_RH_سكور_دويس_نوت_طابق` | `cvss.exceptions.CVSS2RHScoreDoesNotMatch` | دالة |
| `كفس_يكسيبتيونس_CVSS_2_RH_مالفورميد_خطأ` | `cvss.exceptions.CVSS2RHMalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_2_خطأ` | `cvss.exceptions.CVSS2Error` | دالة |
| `كفس_يكسيبتيونس_CVSS_2_مالفورميد_خطأ` | `cvss.exceptions.CVSS2MalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_2_مانداتوري_خطأ` | `cvss.exceptions.CVSS2MandatoryError` | دالة |
| `كفس_يكسيبتيونس_CVSS_3_RH_سكور_دويس_نوت_طابق` | `cvss.exceptions.CVSS3RHScoreDoesNotMatch` | دالة |
| `كفس_يكسيبتيونس_CVSS_3_RH_مالفورميد_خطأ` | `cvss.exceptions.CVSS3RHMalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_3_خطأ` | `cvss.exceptions.CVSS3Error` | دالة |
| `كفس_يكسيبتيونس_CVSS_3_مالفورميد_خطأ` | `cvss.exceptions.CVSS3MalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_3_مانداتوري_خطأ` | `cvss.exceptions.CVSS3MandatoryError` | دالة |
| `كفس_يكسيبتيونس_CVSS_4_RH_سكور_دويس_نوت_طابق` | `cvss.exceptions.CVSS4RHScoreDoesNotMatch` | دالة |
| `كفس_يكسيبتيونس_CVSS_4_RH_مالفورميد_خطأ` | `cvss.exceptions.CVSS4RHMalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_4_خطأ` | `cvss.exceptions.CVSS4Error` | دالة |
| `كفس_يكسيبتيونس_CVSS_4_مالفورميد_خطأ` | `cvss.exceptions.CVSS4MalformedError` | دالة |
| `كفس_يكسيبتيونس_CVSS_4_مانداتوري_خطأ` | `cvss.exceptions.CVSS4MandatoryError` | دالة |
| `كفس_يكسيبتيونس_CVSS_خطأ` | `cvss.exceptions.CVSSError` | دالة |
| `كفس_ينتيراكتيف_اسك_ينتيراكتيفيلي` | `cvss.interactive.ask_interactively` | دالة |
| `كفس_ينتيراكتيف_كولور` | `cvss.interactive.color` | دالة |
| `كفس_كفس_2_ROUND_HALF_UP` | `cvss.cvss2.ROUND_HALF_UP` | ثابت |
| `كفس_كفس_3_ROUND_سيلينج` | `cvss.cvss3.ROUND_CEILING` | ثابت |
| `كفس_كفس_4_ROUND_HALF_UP` | `cvss.cvss4.ROUND_HALF_UP` | ثابت |
| `كفس_كفس_4_يبسيلون` | `cvss.cvss4.EPSILON` | ثابت |
| `كفس_كفس_كالكولاتور_PAD` | `cvss.cvss_calculator.PAD` | ثابت |
| `كفس_كفس_كالكولاتور_افتراضي_فيرسيون` | `cvss.cvss_calculator.DEFAULT_VERSION` | ثابت |
| `كفس_كونستانتس_4_يبسيلون` | `cvss.constants4.EPSILON` | ثابت |

// 돌봄 릴레이 (Care Relay) — synthetic demo data.
// Every person, drug, date and address below is invented for the demo.
// No real person's health data is collected, stored or sent.
// KO is the primary locale; EN fields power the English demo for judges.

export const DISCLAIMER =
  '모든 인물·약·날짜·주소는 합성(가상) 데이터입니다. 의학적 조언이 아니며, 복용 전 약사·처방의에게 확인하세요.'

export const DISCLAIMER_EN =
  'All people, drugs, dates and addresses are synthetic demo data. This is not medical advice; confirm with a pharmacist or prescriber before taking any medicine.'

export const PARENT = { name: '김순자', nameEn: 'Kim Sun-ja', age: 72, label: '어머니', labelEn: 'Mother', synthetic: true }

export const MEDS = [
  {
    id: 'med-amlodipine',
    name: '암로디핀',
    nameEn: 'Amlodipine',
    dose: '5mg',
    schedule: '아침 1회',
    scheduleEn: 'once every morning',
    purpose: '혈압',
    purposeEn: 'blood pressure',
    newlyPrescribed: false,
  },
  {
    id: 'med-metformin',
    name: '메트포르민',
    nameEn: 'Metformin',
    dose: '500mg',
    schedule: '아침·저녁',
    scheduleEn: 'morning & evening',
    purpose: '혈당',
    purposeEn: 'blood sugar',
    newlyPrescribed: false,
  },
  {
    id: 'med-ibuprofen',
    name: '이부프로펜',
    nameEn: 'Ibuprofen',
    dose: '200mg',
    schedule: '통증 있을 때',
    scheduleEn: 'as needed for pain',
    purpose: '진통·소염',
    purposeEn: 'pain & inflammation',
    newlyPrescribed: true,
    prescribedOn: '2027-01-15',
  },
]

export const NEXT_REFILL = { date: '2027-01-22', label: '1월 22일(금)', labelEn: 'Fri, Jan 22' }

export const PICKUP_SLOTS = [
  {
    id: 'thu-10',
    label: '목요일 오전 10시',
    labelEn: 'Thursday 10:00 AM',
    day: '목요일',
    dayEn: 'Thursday',
    window: '오전 10시~오후 4시',
    windowEn: '10:00 AM – 4:00 PM',
  },
  {
    id: 'thu-14',
    label: '목요일 오후 2시',
    labelEn: 'Thursday 2:00 PM',
    day: '목요일',
    dayEn: 'Thursday',
    window: '오전 10시~오후 4시',
    windowEn: '10:00 AM – 4:00 PM',
  },
  {
    id: 'fri-15',
    label: '금요일 오후 3시',
    labelEn: 'Friday 3:00 PM',
    day: '금요일',
    dayEn: 'Friday',
    window: '오후 2시~6시',
    windowEn: '2:00 PM – 6:00 PM',
  },
]

export const CARE_STATE = {
  parent: PARENT,
  meds: MEDS,
  schedule: {
    nextRefillDate: NEXT_REFILL.date,
    nextRefillLabel: NEXT_REFILL.label,
    nextRefillLabelEn: NEXT_REFILL.labelEn,
    nextAppointment: '2027-01-27 오전 10시 30분',
    nextAppointmentEn: 'Wed, Jan 27, 10:30 AM',
  },
  pickupConfirmed: null,
  guardianNotes: [],
  pharmacy: {
    name: '햇살약국',
    nameEn: 'Sunshine Pharmacy',
    label: '햇살약국 · Care Pharmacy',
    labelEn: 'Sunshine Pharmacy · Care Pharmacy',
    network: 'care_pharmacy',
  },
  clinic: {
    name: '푸른동네의원',
    nameEn: 'Green Clinic',
    label: '푸른동네의원 · Care Clinic',
    labelEn: 'Green Clinic · Care Clinic',
    network: 'care_clinic',
  },
  disclaimer: DISCLAIMER,
  disclaimerEn: DISCLAIMER_EN,
}

// Private context — NEVER forwarded to a peer site (sly_data, deny by default).
export const PRIVATE_CONTEXT = {
  guardian_contact: '가상 보호자 연락처',
  home_address: '서울시 가상구 돌봄길 1 (가상 주소)',
  resident_id: '가상 주민등록번호',
  insurance_id: '가상 건강보험증 번호',
}

export const PHARMACY_STATE = {
  name: '햇살약국',
  nameEn: 'Sunshine Pharmacy',
  label: '햇살약국 · Care Pharmacy',
  labelEn: 'Sunshine Pharmacy · Care Pharmacy',
  network: 'care_pharmacy',
  hours: '평일 09:00–19:00 · 토 10:00–15:00',
  address: '서울시 가상구 햇살로 12 (합성 주소)',
  phone: '02-000-0000 (가상)',
  pharmacist: '가상 약사',
  nextRefill: NEXT_REFILL,
  pickupSlots: PICKUP_SLOTS,
  synthetic: true,
}

export const CLINIC_STATE = {
  name: '푸른동네의원',
  nameEn: 'Green Clinic',
  label: '푸른동네의원 · Care Clinic',
  labelEn: 'Green Clinic · Care Clinic',
  network: 'care_clinic',
  hours: '평일 09:00–18:00 (점심 12:30–13:30)',
  address: '서울시 가상구 푸른길 8 (합성 주소)',
  phone: '02-000-0001 (가상)',
  doctor: '가상 처방의',
  nextAppointment: '2027-01-27 오전 10시 30분',
  nextAppointmentEn: 'Wed, Jan 27, 10:30 AM',
  synthetic: true,
}

import { expect, test } from 'vitest'
import { add, between, chance, many } from './format'

test('days are counted in whole days, also when the clocks change', () => {
  expect(add('2027-03-27', 2)).toBe('2027-03-29')
  expect(between('2027-03-27', '2027-03-29')).toBe(2)
  expect(between('2027-01-04', '2026-12-30')).toBe(-5)
})
test('small chances are not shown as zero, or large ones as certain', () => {
  expect([chance(0.0004), chance(0.012), chance(0.9951), chance(0)]).toEqual(['under 0.1%', '1.2%', 'over 99%', '0.0%'])
})
test('one and many', () => {
  expect([many(1, 'train'), many(1200, 'train')]).toEqual(['1 train', '1,200 trains'])
})
